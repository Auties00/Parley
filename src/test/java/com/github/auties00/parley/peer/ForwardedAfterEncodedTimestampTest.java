package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A sender whose encoded track is replaced by a forwarded one goes on with one RTP stream: same SSRC, continuous
/// sequence numbers, and, as `RtpTimeline` promises for a replaced track, RTP timestamps that "keep moving forward"
/// by the wall time elapsed. The first forwarded picture is another picture than the last encoded one, taken later, so
/// it must not carry the last encoded picture's RTP timestamp: RFC 3550 section 5.1 gives the packets of one frame
/// equal timestamps, and a receiver that groups packets by timestamp merges the two pictures.
@DisplayName("timestamps when a forwarded track replaces an encoded one")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ForwardedAfterEncodedTimestampTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);
    /// The last byte of the pictures the subscriber's own encoder writes.
    private static final byte SLATE = 0x55;
    /// The last byte of the publisher's pictures.
    private static final byte PUBLISHED = (byte) 0xAA;

    /// One media packet the subscriber received.
    private record Seen(long ssrc, int sequence, long timestamp, byte last, long nanos) {
    }

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .remoteTrackMode(mode)
                .networkStack(new LoopbackStack())
                .build());
    }

    private static void connect(PeerConnection offerer, PeerConnection answerer) throws InterruptedException {
        offerer.setLocalDescription(offerer.createOffer());
        assertTrue(offerer.awaitIceGatheringComplete(TIMEOUT));
        answerer.setRemoteDescription(offerer.localDescription().orElseThrow());
        answerer.setLocalDescription(answerer.createAnswer());
        assertTrue(answerer.awaitIceGatheringComplete(TIMEOUT));
        offerer.setRemoteDescription(answerer.localDescription().orElseThrow());
        assertTrue(offerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
        assertTrue(answerer.awaitConnectionState(PeerConnectionState.CONNECTED, TIMEOUT));
    }

    /// Writes 30 one-packet pictures a second to `track`, a key frame every tenth, each ending in `last`.
    private static Thread encoder(LocalEncodedTrack track, byte last, AtomicBoolean stop) {
        return Thread.ofVirtual().start(() -> {
            var start = System.nanoTime();
            for (var index = 0L; !stop.get(); index++) {
                var frame = new byte[600];
                frame[0] = (byte) (index % 10 == 0 ? 0x10 : 0x11);
                frame[frame.length - 1] = last;
                try {
                    track.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), index * 3000 & 0xFFFF_FFFFL,
                            index % 10 == 0));
                } catch (IllegalStateException ended) {
                    return;
                }
                var wait = start + (index + 1) * 33_333_333L - System.nanoTime();
                try {
                    if (wait > 0) {
                        Thread.sleep(Duration.ofNanos(wait));
                    }
                } catch (InterruptedException exception) {
                    return;
                }
            }
        });
    }

    private static void awaitMatch(List<Seen> seen, byte last, int count) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (seen.stream().filter(packet -> packet.last() == last).count() < count) {
            assertTrue(System.nanoTime() < deadline, "too few packets arrived: " + seen.size());
            Thread.sleep(10);
        }
    }

    @Test
    @DisplayName("the first forwarded picture is stamped after the last encoded one")
    void switchToForwarded() throws Exception {
        var stop = new AtomicBoolean();
        var camera = LocalTrack.video("cam");
        var slate = LocalTrack.video("slate");
        var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
        var publisher = peer(RemoteTrackMode.JITTER_BUFFERED);
        var sfu = peer(RemoteTrackMode.RAW_PACKETS);
        var toSubscriber = peer(RemoteTrackMode.JITTER_BUFFERED);
        var subscriber = peer(RemoteTrackMode.RAW_PACKETS);
        var seen = new CopyOnWriteArrayList<Seen>();
        var forwarding = new AtomicBoolean();
        try {
            publisher.addTrack(camera, "s");
            connect(publisher, sfu);
            var sender = toSubscriber.addTrack(slate, "s");
            connect(toSubscriber, subscriber);
            var published = sfu.getReceivers().getFirst().track();
            Thread.ofVirtual().start(() -> {
                try (var packets = published.packets()) {
                    for (var packet : packets) {
                        if (forwarding.get()) {
                            forwarded.write(packet);
                        }
                    }
                } catch (IllegalStateException ended) {
                    // the forwarded track ended with the test
                }
            });
            forwarded.addListener(event -> {
                if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                    sfu.getReceivers().getFirst().requestKeyFrame();
                }
            });
            var remote = subscriber.getReceivers().getFirst().track();
            Thread.ofVirtual().start(() -> {
                try (var packets = remote.packets()) {
                    for (var packet : packets) {
                        if (packet.media()) {
                            var payload = packet.packet().payload();
                            seen.add(new Seen(packet.packet().ssrc(), packet.packet().sequence(),
                                    packet.packet().timestamp(), payload.get(payload.limit() - 1),
                                    System.nanoTime()));
                        }
                    }
                }
            });
            encoder(camera, PUBLISHED, stop);
            encoder(slate, SLATE, stop);
            awaitMatch(seen, SLATE, 30);

            sender.replaceTrack(forwarded);
            forwarding.set(true);
            awaitMatch(seen, PUBLISHED, 10);

            Seen lastSlate = null;
            Seen firstForwarded = null;
            for (var packet : seen) {
                if (packet.last() == SLATE) {
                    lastSlate = packet;
                } else if (packet.last() == PUBLISHED && firstForwarded == null) {
                    firstForwarded = packet;
                }
            }
            assertTrue(lastSlate != null && firstForwarded != null);
            assertEquals(lastSlate.ssrc(), firstForwarded.ssrc(), "one RTP stream to the subscriber");
            var elapsedTicks = (firstForwarded.nanos() - lastSlate.nanos()) * 90_000 / 1_000_000_000L;
            var advance = (firstForwarded.timestamp() - lastSlate.timestamp()) & 0xFFFF_FFFFL;
            assertTrue(advance > 0 && advance < 0x8000_0000L,
                    "the first forwarded picture (sequence " + firstForwarded.sequence() + ") carries RTP timestamp "
                            + firstForwarded.timestamp() + ", the last encoded picture (sequence "
                            + lastSlate.sequence() + ") carried " + lastSlate.timestamp() + "; " + elapsedTicks
                            + " ticks of the 90 kHz clock passed between them");
        } finally {
            stop.set(true);
            publisher.close();
            sfu.close();
            toSubscriber.close();
            subscriber.close();
            forwarded.stop();
        }
    }
}
