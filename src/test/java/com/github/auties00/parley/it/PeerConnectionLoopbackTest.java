package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.PeerConnectionState;
import com.github.auties00.parley.peer.SignalingState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.it.Loopback.connect;
import static com.github.auties00.parley.it.Loopback.peer;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Two peer connections in one JVM over loopback: ICE, DTLS, SRTP, RTP and SCTP end to end.
@DisplayName("loopback peer connections")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class PeerConnectionLoopbackTest {
    static EncodedFrame opusFrame(long timestamp) {
        var payload = new byte[60];
        payload[0] = (byte) 0x78;
        for (var index = 1; index < payload.length; index++) {
            payload[index] = (byte) (timestamp + index);
        }
        return EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(payload), timestamp, true);
    }

    @Test
    @DisplayName("opens a data channel created before the offer and carries text and binary both ways")
    void dataChannel() throws Exception {
        try (var a = peer(); var b = peer()) {
            var channel = a.pc.createDataChannel("chat");
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            channel.awaitOpen(Loopback.TIMEOUT);
            channel.send("hello");
            assertEquals(new DataChannelMessage.Text("hello"), remote.receive(Loopback.TIMEOUT).orElseThrow());
            remote.send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
            var binary = (DataChannelMessage.Binary) channel.receive(Loopback.TIMEOUT).orElseThrow();
            assertEquals(3, binary.value().remaining());
            assertEquals("chat", remote.label());
        }
    }

    @Test
    @DisplayName("opens a data channel over ICE, DTLS and SCTP on the IPv6 loopback address")
    void dataChannelOverIpv6() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(ipv6Loopback(), "::1 cannot be bound");
        try (var a = peer(builder -> builder.networkStack(LoopbackOnlyStack.createIpv6()));
             var b = peer(builder -> builder.networkStack(LoopbackOnlyStack.createIpv6()))) {
            var channel = a.pc.createDataChannel("v6");
            connect(a, b);
            var remote = b.await(PeerConnectionEvent.RemoteDataChannel.class, event -> true).channel();
            channel.awaitOpen(Loopback.TIMEOUT);
            channel.send("over ::1");
            assertEquals(new DataChannelMessage.Text("over ::1"), remote.receive(Loopback.TIMEOUT).orElseThrow());
        }
    }

    /// {@return whether a UDP socket can be bound on `::1`}
    private static boolean ipv6Loopback() {
        try (var socket = new java.net.DatagramSocket(new java.net.InetSocketAddress(
                java.net.InetAddress.ofLiteral("::1"), 0))) {
            return true;
        } catch (java.io.IOException exception) {
            return false;
        }
    }

    @Test
    @DisplayName("sends audio frames that come out of the remote track in order, nearly all of them")
    void audio() throws Exception {
        try (var a = peer(); var b = peer()) {
            var track = LocalTrack.audio("mic");
            a.pc.addTrack(track, List.of("stream"));
            connect(a, b);
            var event = b.await(PeerConnectionEvent.Track.class, e -> true);
            assertEquals(List.of("stream"), event.streams());
            var remote = event.receiver().track();
            var written = 150;
            var received = 0;
            var last = -1L;
            try (var frames = remote.frames()) {
                // Paces by each frame's own send time, as a capture clock does: a plain sleep(20) lasts about 28 ms
                // on Windows, which makes the sender 40% slower than its timestamps and lets the jitter buffer
                // rightly discard the frames that arrive after their playout time.
                var writer = Thread.ofVirtual().start(() -> {
                    var start = System.nanoTime();
                    for (var index = 0; index < written && !Thread.currentThread().isInterrupted(); index++) {
                        track.write(opusFrame(index * 960L));
                        var wait = start + (index + 1) * 20_000_000L - System.nanoTime();
                        try {
                            if (wait > 0) {
                                Thread.sleep(Duration.ofNanos(wait));
                            }
                        } catch (InterruptedException exception) {
                            return;
                        }
                    }
                });
                var deadline = System.nanoTime() + Loopback.TIMEOUT.toNanos();
                try {
                    // Reads until the writer is done and the jitter buffer has played out what it held.
                    while (System.nanoTime() < deadline) {
                        var frame = frames.next(Duration.ofSeconds(1));
                        if (frame.isEmpty()) {
                            if (!writer.isAlive()) {
                                break;
                            }
                            continue;
                        }
                        // The sender starts its timeline at a random timestamp, so the order is the serial one of
                        // RFC 1982 on 32 bits
                        var step = (frame.get().rtpTimestamp() - last) & 0xFFFF_FFFFL;
                        assertTrue(last < 0 || step > 0 && step < 0x8000_0000L, "frames arrive in timestamp order");
                        last = frame.get().rtpTimestamp();
                        received++;
                    }
                } finally {
                    writer.interrupt();
                    writer.join();
                }
                assertEquals(0, frames.dropped(), "the reader keeps up with 50 frames a second");
            }
            assertTrue(b.pc.getReceivers().getFirst().getSynchronizationSources().size() == 1);
            var inbound = b.pc.getStats().stream(com.github.auties00.parley.stats.InboundRtpStreamStats.class)
                    .filter(stream -> stream.packetsReceived() > 0).findFirst().orElseThrow();
            // The loopback loses nothing, so nearly every frame written comes out of the jitter buffer.
            assertTrue(received >= written * 9 / 10, "received " + received + " of " + written + " frames; "
                    + inbound);
            assertTrue(inbound.packetsReceived() >= written * 9 / 10, "received " + inbound.packetsReceived()
                    + " of " + written + " packets");
            assertEquals(0, inbound.packetsLost(), "packets lost on a lossless loopback");
            assertTrue(inbound.packetsDiscarded() <= written / 10, "discarded " + inbound.packetsDiscarded()
                    + " of " + written + " packets");
            var stats = a.pc.getStats();
            assertTrue(stats.stream(com.github.auties00.parley.stats.OutboundRtpStreamStats.class)
                    .anyMatch(outbound -> outbound.packetsSent() > 0));
            var transport = stats.all(com.github.auties00.parley.stats.TransportStats.class).getFirst();
            var pair = transport.selectedCandidatePairId().flatMap(id -> stats.get(id,
                    com.github.auties00.parley.stats.IceCandidatePairStats.class)).orElseThrow();
            assertTrue(pair.nominated());
            assertTrue(transport.dtlsCipher().isPresent() && transport.srtpCipher().isPresent());
            assertEquals(SignalingState.STABLE, a.pc.signalingState());
            assertEquals(PeerConnectionState.CONNECTED, a.pc.connectionState());
        }
    }
}
