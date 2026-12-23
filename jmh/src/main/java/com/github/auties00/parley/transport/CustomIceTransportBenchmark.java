package com.github.auties00.parley.transport;

import com.github.auties00.parley.ice.CustomIceTransport;
import com.github.auties00.parley.ice.IceCandidatePair;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.ice.IceTransportStatistics;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/// One RTP packet sent by a [MediaTransport] built over a [CustomIceTransport] and received by another, the path an
/// application with its own connectivity (a relay leg it set up, a transport that switches between agents) takes:
/// the sender's RTP transport protects the packet and hands it to its custom transport, which delivers it inline to
/// the peer's, whose RTP transport unprotects it for the receiver. The inline delivery is a shortcut of the
/// measurement that a real custom transport may not take (see `InlinePath`).
///
/// `protection` is `sdes`, SRTP keyed from two `a=crypto` lines, or `plain`, unprotected RTP. Over the custom
/// transport the media path adds nothing per packet to the RTP transport's own work: the media transport reads the
/// transport only once, when it is established, so neither allocates per packet beyond what the RTP transport does.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class CustomIceTransportBenchmark {
    @Param({"sdes", "plain"})
    public String protection;

    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    private MediaTransport sender;
    private MediaTransport receiver;
    private ByteBuffer packet;
    private byte[] payload;
    private int sequence;
    private long timestamp;

    @Setup
    public void setup(Blackhole blackhole) throws Exception {
        var left = new InlinePath();
        var right = new InlinePath();
        left.peer = right;
        right.peer = left;
        sender = MediaTransport.builder().mediaTimeout(Duration.ofHours(1)).buildOver(left);
        receiver = MediaTransport.builder().mediaTimeout(Duration.ofHours(1))
                .rtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)))
                .buildOver(right);
        switch (protection) {
            case "sdes" -> {
                var first = crypto(1);
                var second = crypto(2);
                sender.establishSdes(first, second, Duration.ofSeconds(5));
                receiver.establishSdes(second, first, Duration.ofSeconds(5));
            }
            case "plain" -> {
                sender.establishPlain(Duration.ofSeconds(5));
                receiver.establishPlain(Duration.ofSeconds(5));
            }
            default -> throw new IllegalArgumentException(protection);
        }
        packet = ByteBuffer.allocate(12 + 1200 + 64);
        payload = new byte[1200];
        new Random(5).nextBytes(payload);
    }

    @TearDown
    public void tearDown() {
        var delivered = receiver.statistics().rtp().orElseThrow().rtpPacketsReceived();
        sender.close();
        receiver.close();
        if (delivered == 0) {
            throw new IllegalStateException("no packet reached the receiver");
        }
    }

    /// {@return an `a=crypto` line of random material}
    private static SdesCrypto crypto(long seed) {
        var material = new byte[SUITE.masterKeyLength() + SUITE.masterSaltLength()];
        new Random(seed).nextBytes(material);
        return new SdesCrypto(1, SUITE, material);
    }

    private ByteBuffer nextPacket() {
        var seq = sequence++ & 0xFFFF;
        timestamp += 3000;
        packet.clear();
        packet.put((byte) 0x80).put((byte) 96).putShort((short) seq).putInt((int) timestamp).putInt(0x11223344)
                .put(payload);
        return packet.flip();
    }

    /// Sends one packet over the custom transport and receives it at the peer.
    @Benchmark
    public void sendAndReceive() throws IOException {
        sender.sendRtp(nextPacket());
    }

    /// A custom ICE transport that is connected from the start and delivers each datagram inline to its peer's
    /// receiver.
    ///
    /// Delivering on the sending thread breaks [CustomIceTransport]'s contract on purpose, which has a transport call
    /// its receiver on a thread of its own: it keeps a hand-off between threads, and the allocation and parks that
    /// would bring, out of the measurement, which is of the media path alone. Nothing measured relies on the receiver
    /// running on another thread, so the figures are those of the media path a conforming transport feeds.
    private static final class InlinePath implements CustomIceTransport {
        private InlinePath peer;
        private volatile PacketReceiver receiver = (_, _) -> {
        };

        @Override
        public void send(ByteBuffer datagram) {
            peer.receiver.receive(datagram, System.nanoTime());
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public IceTransportState state() {
            return IceTransportState.CONNECTED;
        }

        @Override
        public Optional<IceCandidatePair> selectedPair() {
            return Optional.empty();
        }

        @Override
        public IceTransportStatistics statistics() {
            return new IceTransportStatistics(IceRole.CONTROLLING, IceTransportState.CONNECTED,
                    IceGatheringState.COMPLETE, Optional.empty(), 0, 0, 0, 0, 0, List.of(), List.of(), List.of(), 0);
        }

        @Override
        public void addEventListener(Consumer<? super IceEvent> listener) {
        }

        @Override
        public void removeEventListener(Consumer<? super IceEvent> listener) {
        }

        @Override
        public void close() {
        }
    }
}
