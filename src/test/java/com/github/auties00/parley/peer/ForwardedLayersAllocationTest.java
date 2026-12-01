package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.extension.VideoLayersAllocation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An SFU that forwards one simulcast layer of a publisher to a subscriber sends the subscriber one RTP stream. The
/// video layers allocation header extension describes the RTP streams of the sender that writes it: "RTP stream index
/// ... of the RTP stream this packet belongs to" among the sender's simulcast streams, and the layers active on each.
/// A forwarded packet that carries the publisher's allocation unchanged tells the subscriber that the SFU sends three
/// simulcast streams and that this one is the publisher's second, so [RtpReceiver#videoLayersAllocation()] reports
/// streams the subscriber never receives: the forwarded stream must declare itself as stream `0` and declare no other
/// RTP stream (or carry no allocation), as `LocalForwardedTrack` replaces the other per-stream header extensions
/// (`mid`, `rid`, transport-wide sequence numbers) with the sender's own.
@DisplayName("video layers allocation on a forwarded simulcast layer")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ForwardedLayersAllocationTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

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

    @Test
    @DisplayName("the subscriber is told of the one stream it receives")
    void forwardedLayer() throws Exception {
        var stop = new AtomicBoolean();
        var camera = LocalTrack.video("cam");
        var forwarded = LocalTrack.forwarded("relay", MediaKind.VIDEO);
        var publisher = peer(RemoteTrackMode.JITTER_BUFFERED);
        var sfu = peer(RemoteTrackMode.RAW_PACKETS);
        var toSubscriber = peer(RemoteTrackMode.JITTER_BUFFERED);
        var subscriber = peer(RemoteTrackMode.RAW_PACKETS);
        var rids = List.of("q", "h", "f");
        try {
            publisher.addTransceiver(camera, TransceiverInit.builder().direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("q"), Encoding.ofRid("h"), Encoding.ofRid("f"))).build());
            connect(publisher, sfu);
            var published = sfu.getReceivers().getFirst();
            assertTrue(published.rids().containsAll(rids), "the SFU receives the three layers: " + published.rids());
            toSubscriber.addTrack(forwarded, "s");
            connect(toSubscriber, subscriber);
            forwarded.addListener(event -> {
                if (event instanceof LocalTrackEvent.KeyFrameRequested) {
                    published.requestKeyFrame("h");
                }
            });
            Thread.ofVirtual().start(() -> {
                try (var packets = published.track().packets()) {
                    for (var packet : packets) {
                        if (packet.rid().filter("h"::equals).isPresent()) {
                            forwarded.write(packet);
                        }
                    }
                } catch (IllegalStateException ended) {
                    // the forwarded track ended with the test
                }
            });
            Thread.ofVirtual().start(() -> {
                var start = System.nanoTime();
                for (var index = 0L; !stop.get(); index++) {
                    for (var rid : rids) {
                        var frame = new byte[800];
                        frame[0] = (byte) (index % 15 == 0 ? 0x10 : 0x11);
                        try {
                            camera.write(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), index * 3000L,
                                    index % 15 == 0), rid);
                        } catch (IllegalStateException ended) {
                            return;
                        }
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
            var receiver = subscriber.getReceivers().getFirst();
            var received = new CountDownLatch(150);
            Thread.ofVirtual().start(() -> {
                try (var packets = receiver.track().packets()) {
                    for (var _ : packets) {
                        received.countDown();
                    }
                } catch (IllegalStateException ended) {
                    // the subscriber closed with the test
                }
            });
            assertTrue(received.await(TIMEOUT.toNanos(), TimeUnit.NANOSECONDS),
                    "the subscriber receives the forwarded layer");
            var declared = receiver.videoLayersAllocation();
            assertTrue(declared.isEmpty() || declared.get().rtpStreamIndex() == 0
                            && declared.get().activeLayers().stream().allMatch(layer -> layer.rtpStreamIndex() == 0),
                    "the subscriber receives one RTP stream from the SFU, which declares it as stream "
                            + declared.map(VideoLayersAllocation::rtpStreamIndex).orElse(-1) + " with active layers "
                            + declared.map(VideoLayersAllocation::activeLayers).orElse(List.of()));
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
