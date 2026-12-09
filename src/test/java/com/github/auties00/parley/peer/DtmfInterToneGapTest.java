package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// W3C webrtc-pc `insertDTMF` plays each tone for `duration` and leaves `interToneGap` before the next, and lets the
/// user agent lengthen either only to align with RTP packets: "it MUST not increase either of them by more than the
/// duration of a single RTP audio packet". The gap the peer sees between two tones, from the end of the first event
/// (its RTP timestamp plus its final duration) to the RTP timestamp of the next, must therefore be the gap
/// `insertDtmf` was given, at most one 20 ms audio packet longer, although the copies of each end packet are sent
/// after the tone's duration.
@DisplayName("DTMF inter-tone gap on the wire")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DtmfInterToneGapTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    /// The duration of an audio packet of the call.
    private static final Duration AUDIO_PACKET = Duration.ofMillis(20);

    /// One received RFC 4733 packet.
    private record Event(long timestamp, int event, boolean end, int duration, int clockRate) {
    }

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .remoteTrackMode(mode)
                .networkStack(new LoopbackStack())
                .build());
    }

    @ParameterizedTest(name = "duration {0} ms, gap {1} ms")
    @CsvSource({"100, 70", "100, 30", "40, 30"})
    @DisplayName("the second tone starts one gap after the first ends")
    void gap(int durationMillis, int gapMillis) throws Exception {
        com.github.auties00.parley.it.RealtimeTimer.assumeRealtime();
        var mic = LocalTrack.audio("mic");
        var stop = new AtomicBoolean();
        var writer = Thread.ofVirtual().start(() -> {
            var start = System.nanoTime();
            for (var index = 0L; !stop.get(); index++) {
                var payload = new byte[60];
                payload[0] = 0x78;
                mic.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload), index * 960 & 0xFFFF_FFFFL, true));
                var wait = start + (index + 1) * AUDIO_PACKET.toNanos() - System.nanoTime();
                try {
                    if (wait > 0) {
                        Thread.sleep(Duration.ofNanos(wait));
                    }
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
        var a = peer(RemoteTrackMode.JITTER_BUFFERED);
        var b = peer(RemoteTrackMode.RAW_PACKETS);
        var events = new CopyOnWriteArrayList<Event>();
        try {
            var sender = a.addTrack(mic, "s");
            a.setLocalDescription(a.createOffer());
            assertTrue(a.awaitIceGatheringComplete(TIMEOUT));
            b.setRemoteDescription(a.localDescription().orElseThrow());
            b.setLocalDescription(b.createAnswer());
            assertTrue(b.awaitIceGatheringComplete(TIMEOUT));
            a.setRemoteDescription(b.localDescription().orElseThrow());
            assertTrue(a.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var remote = b.getReceivers().getFirst().track();
            Thread.ofVirtual().start(() -> {
                try (var packets = remote.packets()) {
                    for (var packet : packets) {
                        var codec = packet.codec();
                        if (codec.isPresent() && codec.get().mimeType().toLowerCase(Locale.ROOT)
                                .equals("audio/telephone-event")) {
                            var payload = packet.packet().payload();
                            events.add(new Event(packet.packet().timestamp(), payload.get(0) & 0xFF,
                                    (payload.get(1) & 0x80) != 0, payload.getShort(2) & 0xFFFF,
                                    codec.get().clockRate()));
                        }
                    }
                }
            });
            var dtmf = sender.dtmf().orElseThrow();
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!dtmf.canInsertDtmf()) {
                assertTrue(System.nanoTime() < deadline, "DTMF never became possible");
                Thread.sleep(10);
            }
            Thread.sleep(300);
            dtmf.insertDtmf("12", Duration.ofMillis(durationMillis), Duration.ofMillis(gapMillis));
            deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (events.stream().noneMatch(event -> event.event() == 2 && event.end())) {
                assertTrue(System.nanoTime() < deadline, "the second tone never ended; events: " + events);
                Thread.sleep(10);
            }
            List<Event> first = new ArrayList<>(events.stream().filter(event -> event.event() == 1).toList());
            List<Event> second = new ArrayList<>(events.stream().filter(event -> event.event() == 2).toList());
            var rate = first.getFirst().clockRate();
            var firstEnd = first.stream().filter(Event::end).findFirst().orElseThrow();
            assertEquals(durationMillis, firstEnd.duration() * 1000L / rate, 20,
                    "the first tone lasts its duration");
            var gapTicks = (int) (second.getFirst().timestamp() - firstEnd.timestamp()) - firstEnd.duration();
            var gap = gapTicks * 1000L / rate;
            assertTrue(gap <= gapMillis + AUDIO_PACKET.toMillis(),
                    "insertDtmf asked for a gap of " + gapMillis + " ms after a tone of " + durationMillis
                            + " ms, but the second event starts " + gap + " ms after the first one ends (RTP timestamp "
                            + firstEnd.timestamp() + " + " + firstEnd.duration() + " -> "
                            + second.getFirst().timestamp() + " at " + rate + " Hz)");
        } finally {
            stop.set(true);
            a.close();
            b.close();
            writer.join(2000);
        }
    }
}
