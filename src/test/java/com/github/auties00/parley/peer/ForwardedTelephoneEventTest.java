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
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An SFU relays a publisher's audio to a subscriber through a [LocalForwardedTrack]; the publisher's RFC 4733
/// telephone events must reach the subscriber mapped to its section's telephone-event payload type, like the media
/// codec's packets.
@DisplayName("telephone events through a forwarded audio track")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ForwardedTelephoneEventTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static PeerConnection peer(RemoteTrackMode mode) {
        return PeerConnection.create(Configuration.builder()
                .loopbackCandidates(true)
                .tcpCandidates(false)
                .networkStack(new LoopbackStack())
                .remoteTrackMode(mode)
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
    }

    @Test
    @DisplayName("reach the subscriber")
    void tonesReachSubscriber() throws Exception {
        var publisher = peer(RemoteTrackMode.JITTER_BUFFERED);
        var sfuIn = peer(RemoteTrackMode.RAW_PACKETS);
        var sfuOut = peer(RemoteTrackMode.JITTER_BUFFERED);
        var subscriber = peer(RemoteTrackMode.JITTER_BUFFERED);
        var microphone = LocalTrack.audio("mic");
        var relay = LocalTrack.forwarded("relay", MediaKind.AUDIO);
        var stop = new AtomicBoolean();
        var forwardedPackets = new AtomicLong();
        var eventPackets = new AtomicLong();
        var readers = new CopyOnWriteArrayList<Thread>();
        var tones = new CopyOnWriteArrayList<Character>();
        var subscriberTrack = new AtomicReference<RemoteTrack>();
        try {
            var sender = publisher.addTrack(microphone, "s");
            sfuOut.addTrack(relay, "relay");
            sfuIn.addListener(event -> {
                if (event instanceof PeerConnectionEvent.Track track) {
                    readers.add(Thread.ofVirtual().start(() -> {
                        try (var packets = track.receiver().track().packets()) {
                            for (var packet : packets) {
                                if (packet.codec().filter(codec -> codec.name().equalsIgnoreCase("telephone-event"))
                                        .isPresent()) {
                                    eventPackets.incrementAndGet();
                                }
                                relay.write(packet);
                                forwardedPackets.incrementAndGet();
                            }
                        } catch (RuntimeException ended) {
                            // the relay or the connection closed
                        }
                    }));
                }
            });
            subscriber.addListener(event -> {
                if (event instanceof PeerConnectionEvent.Track track) {
                    subscriberTrack.set(track.receiver().track());
                    track.receiver().track().addListener(trackEvent -> {
                        if (trackEvent instanceof RemoteTrackEvent.ToneReceived(var tone, var ignored, var volume)) {
                            tones.add(tone);
                        }
                    });
                }
            });
            readers.add(Thread.ofPlatform().start(() -> {
                var start = System.nanoTime();
                for (var index = 0; !stop.get(); index++) {
                    var wait = start + index * 20_000_000L - System.nanoTime();
                    if (wait > 0) {
                        try {
                            Thread.sleep(Duration.ofNanos(wait));
                        } catch (InterruptedException exception) {
                            return;
                        }
                    }
                    var data = new byte[80];
                    data[0] = (byte) 0x78;
                    try {
                        microphone.write(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(data), index * 960L, false));
                    } catch (IllegalStateException ended) {
                        return;
                    }
                }
            }));
            connect(sfuOut, subscriber);
            connect(publisher, sfuIn);
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (forwardedPackets.get() < 50 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(forwardedPackets.get() >= 50, "the SFU forwards the publisher's audio");
            var dtmf = sender.dtmf().orElseThrow();
            assertTrue(dtmf.canInsertDtmf());
            dtmf.insertDtmf("159", Duration.ofMillis(120), Duration.ofMillis(60));
            Thread.sleep(2500);
            assertFalse(subscriberTrack.get() == null, "the subscriber got the relayed track");
            assertTrue(eventPackets.get() > 0, "the SFU received the publisher's telephone-event packets");
            assertTrue(tones.containsAll(List.of('1', '5', '9')),
                    "the subscriber heard no relayed tone: " + tones + "; telephone-event packets the SFU wrote to the relay: "
                            + eventPackets);
        } finally {
            stop.set(true);
            publisher.close();
            sfuIn.close();
            sfuOut.close();
            subscriber.close();
            relay.close();
            for (var reader : readers) {
                reader.join(2000);
            }
        }
    }
}
