package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4733 section 2.1: named telephone events "are carried as part of the audio stream and MUST use the same
/// sequence number and timestamp base" (section 2.5.1.2 repeats it). A sender whose track is a
/// [LocalForwardedTrack] (an SFU or a gateway relaying a caller's audio) can play DTMF with its [DtmfSender]: the
/// tones go out on the same RTP stream as the forwarded audio and must continue its timestamps, or a receiver plays the
/// tone at a random time or drops it as late.
@DisplayName("DTMF played on a sender that forwards audio")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class DtmfOnForwardedAudioTimestampTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
                .build());
    }

    /// {@return an Opus packet of the relayed source, 20 ms after the previous one}
    private static RtpPacket opus(int index) throws Exception {
        var payload = ByteBuffer.allocate(60);
        payload.put((byte) 0x78);
        payload.position(payload.capacity()).flip();
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(120)).payloadType(111).ssrc(5555)
                .sequence(100 + index).timestamp(10_000L + 960L * index).marker(index == 0).payload(payload)
                .finish());
    }

    @Test
    @DisplayName("time the events on the forwarded audio's timeline")
    void eventsOnTheAudioTimeline() throws Exception {
        try (var gateway = peer(RemoteTrackMode.JITTER_BUFFERED); var callee = peer(RemoteTrackMode.RAW_PACKETS)) {
            var relay = LocalTrack.forwarded("relay", MediaKind.AUDIO);
            var sender = gateway.addTrack(relay, "relay");
            gateway.setLocalDescription(gateway.createOffer());
            assertTrue(gateway.awaitIceGatheringComplete(TIMEOUT));
            callee.setRemoteDescription(gateway.localDescription().orElseThrow());
            callee.setLocalDescription(callee.createAnswer());
            assertTrue(callee.awaitIceGatheringComplete(TIMEOUT));
            gateway.setRemoteDescription(callee.localDescription().orElseThrow());
            assertTrue(gateway.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
            var remote = callee.getTransceivers().getFirst().receiver().track();
            var received = new CopyOnWriteArrayList<RemoteTrack.Packet>();
            var stop = new AtomicBoolean();
            var reader = Thread.ofVirtual().start(() -> {
                try (var packets = remote.packets()) {
                    while (!stop.get()) {
                        packets.next(Duration.ofMillis(100)).ifPresent(received::add);
                    }
                } catch (Exception ignored) {
                    // the track ended
                }
            });
            var writer = Thread.ofVirtual().start(() -> {
                try {
                    for (var index = 0; !stop.get(); index++) {
                        relay.write(new RemoteTrack.Packet(opus(index), Optional.empty(), 0,
                                Optional.of(Codec.opus()), Map.of(), true));
                        Thread.sleep(20);
                    }
                } catch (Exception exception) {
                    throw new RuntimeException(exception);
                }
            });
            try {
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                var dtmf = sender.dtmf().orElseThrow();
                while (!dtmf.canInsertDtmf() || received.size() < 25) {
                    assertTrue(System.nanoTime() < deadline, "the relayed audio never flowed");
                    Thread.sleep(20);
                }
                dtmf.insertDtmf("1", Duration.ofMillis(100), Duration.ofMillis(70));
                Thread.sleep(1000);
            } finally {
                stop.set(true);
                writer.join();
                reader.join();
            }
            var problems = new ArrayList<String>();
            long lastAudio = -1;
            var events = 0;
            for (var packet : List.copyOf(received)) {
                if (!packet.media() || packet.codec().isEmpty()) {
                    continue;
                }
                var timestamp = packet.packet().timestamp();
                var name = packet.codec().get().name().toLowerCase(Locale.ROOT);
                if (name.equals("opus")) {
                    lastAudio = timestamp;
                } else if (name.equals("telephone-event") && lastAudio >= 0) {
                    events++;
                    // one second at 48 kHz either way of the audio sent just before
                    var distance = Math.abs((int) (timestamp - lastAudio));
                    if (distance > 48_000) {
                        problems.add("event at " + timestamp + " after audio at " + lastAudio);
                    }
                }
            }
            assertTrue(events > 0, "no telephone-event packet reached the callee");
            assertTrue(problems.isEmpty(), "the telephone events are not on the forwarded audio's timestamp"
                    + " base (" + problems.size() + " of " + events + " packets): " + problems.subList(0,
                    Math.min(3, problems.size())));
        }
    }
}
