package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A Parley publisher sends VP8 through an SFU (a `RAW_PACKETS` connection forwarding every packet of the
/// publisher's track, as the README sample does) to a subscriber: the sequence numbers the publisher spends on ULPFEC
/// in RED, or on padding when it negotiates no RTX, reach the SFU as packets without media, which the forwarded track
/// closes, so the subscriber sees no gap, sends no NACK and asks for no key frame beyond its first.
@DisplayName("SFU forwarding over FEC and padding")
@Timeout(value = 90, unit = TimeUnit.SECONDS)
class SfuEmptySequenceTest {
    /// How long a step may take.
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    /// The frames the publisher sends, one packet each.
    private static final int FRAMES = 150;

    /// {@return a connection gathering loopback UDP candidates only}
    private static PeerConnection peer(boolean sfu) {
        var builder = Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack());
        if (sfu) {
            builder.iceLite(true).remoteTrackMode(RemoteTrackMode.RAW_PACKETS);
        }
        return PeerConnection.create(builder.build());
    }

    /// Runs one offer/answer exchange with complete gathering and waits for both sides to connect.
    private static void connect(PeerConnection offerer, PeerConnection answerer) throws Exception {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
        assertTrue(offerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
        assertTrue(answerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
    }

    /// {@return a VP8 frame of 300 bytes, a 320x240 key frame or a delta frame}
    private static ByteBuffer vp8(boolean key) {
        var frame = new byte[300];
        frame[0] = (byte) (key ? 0x10 : 0x11);
        if (key) {
            frame[3] = (byte) 0x9D;
            frame[4] = 0x01;
            frame[5] = 0x2A;
            frame[6] = 0x40;
            frame[7] = 0x01;
            frame[8] = (byte) 0xF0;
        }
        return ByteBuffer.wrap(frame);
    }

    @ParameterizedTest(name = "VP8 {0}")
    @ValueSource(strings = {"red ulpfec rtx", "red ulpfec", "alone"})
    @DisplayName("forwards VP8 with ULPFEC in RED, or with padding on the media SSRC, without a gap the subscriber"
            + " would NACK")
    void noGap(String auxiliary) throws Exception {
        try (var publisher = peer(false); var sfuIn = peer(true); var sfuOut = peer(true);
             var subscriber = peer(false); var sfuEvents = sfuIn.events()) {
            var camera = LocalTrack.video("camera");
            var transceiver = publisher.addTransceiver(camera, TransceiverInit.of(TransceiverDirection.SENDONLY));
            var preferences = new ArrayList<Codec>();
            var capabilities = publisher.getCapabilities(MediaKind.VIDEO).codecs();
            capabilities.stream().filter(codec -> codec.name().equalsIgnoreCase("VP8")).findFirst()
                    .ifPresent(preferences::add);
            for (var codec : capabilities) {
                var name = codec.name().toLowerCase(java.util.Locale.ROOT);
                if (!name.equals("vp8") && List.of(auxiliary.split(" ")).contains(name)) {
                    preferences.add(codec);
                }
            }
            transceiver.setCodecPreferences(preferences);
            connect(publisher, sfuIn);
            RtpReceiver incoming = null;
            while (incoming == null) {
                if (sfuEvents.next(TIMEOUT).orElseThrow() instanceof PeerConnectionEvent.Track track) {
                    incoming = track.receiver();
                }
            }
            var relay = LocalTrack.forwarded("relay", MediaKind.VIDEO);
            sfuOut.addTrack(relay, "relay");
            subscriber.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            connect(subscriber, sfuOut);
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!relay.isSending() && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(relay.isSending(), "the SFU's sender is negotiated to send");
            var source = incoming;
            var withoutMedia = new AtomicInteger();
            var forwarding = Thread.ofVirtual().start(() -> {
                try (var packets = source.track().packets()) {
                    for (var packet : packets) {
                        if (!packet.media()) {
                            withoutMedia.incrementAndGet();
                        }
                        relay.write(packet);
                    }
                } catch (IllegalStateException ended) {
                    // the relay ended
                }
            });
            var relaying = relay.addListener(event -> {
                if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                    source.requestKeyFrame();
                }
            });
            var keyPending = new java.util.concurrent.atomic.AtomicBoolean(true);
            var requests = camera.addListener(event -> {
                if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                    keyPending.set(true);
                }
            });
            var frames = new AtomicInteger();
            var reader = Thread.ofVirtual().start(() -> {
                try (var received = subscriber.getReceivers().getFirst().track().frames()) {
                    for (var ignored : received) {
                        frames.incrementAndGet();
                    }
                } catch (IllegalStateException ended) {
                    // the track ended
                }
            });
            for (var index = 0; index < FRAMES; index++) {
                var key = keyPending.getAndSet(false);
                camera.write(EncodedFrame.of(MediaKind.VIDEO, vp8(key), index * 3000L, key));
                Thread.sleep(33);
            }
            // a NACK or PLI for a gap follows within a few loopback round trips
            Thread.sleep(500);
            List<InboundRtpStreamStats> inbound = subscriber.getStats().all(InboundRtpStreamStats.class);
            List<OutboundRtpStreamStats> forwarded = sfuOut.getStats().all(OutboundRtpStreamStats.class);
            try {
                assertTrue(withoutMedia.get() > 0, "the publisher spent no sequence number on FEC or padding");
                assertEquals(1, inbound.size(), inbound.toString());
                var stats = inbound.getFirst();
                assertEquals(0, stats.packetsLost(), "lost: " + inbound);
                assertEquals(0, stats.nackCount(), "NACKs: " + inbound + ", forwarded " + forwarded);
                assertTrue(stats.pliCount().orElseThrow() <= 1, "PLIs beyond the join: " + inbound);
                assertTrue(frames.get() >= FRAMES - 5, frames.get() + " frames of " + FRAMES);
            } finally {
                relaying.close();
                requests.close();
                relay.close();
                forwarding.join(TIMEOUT.toMillis());
                subscriber.close();
                reader.join(TIMEOUT.toMillis());
            }
        }
    }
}
