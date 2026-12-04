package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// SRTP protection and unprotection through [SrtpTransport], SDES-keyed, over an in-memory path that hands each
/// protected datagram to the peer on the sending thread.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpBenchmark {
    @Param({"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    public String suite;

    @Param({"1200"})
    public int payloadSize;

    private SrtpTransport sender;
    private SrtpTransport receiver;
    private Link link;
    private ByteBuffer packet;
    private byte[] payload;
    private int sequence;
    private long timestamp;

    /// A path whose send calls the peer's receiver, or drops the datagram when `deliver` is off.
    static final class Link {
        final End left = new End();
        final End right = new End();
        boolean deliver = true;
        /// Whether a delivered datagram arrives behind a 2-byte length prefix in [#framed].
        boolean frame;
        /// The buffer a framed datagram arrives in.
        final ByteBuffer framed = ByteBuffer.allocate(2048);

        final class End implements DatagramTransport {
            PacketReceiver receiver = (_, _) -> { };
            End peer;

            @Override
            public void send(ByteBuffer datagram) {
                if (deliver && frame) {
                    framed.clear();
                    framed.putShort((short) datagram.remaining()).put(datagram).flip().position(2);
                    peer.receiver.receive(framed, 0);
                } else if (deliver) {
                    peer.receiver.receive(datagram, 0);
                }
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
            public void close() {
            }
        }

        Link() {
            left.peer = right;
            right.peer = left;
        }
    }

    static SdesCrypto crypto(SrtpCryptoSuite suite, long seed) {
        var material = new byte[suite.masterKeyLength() + suite.masterSaltLength()];
        new Random(seed).nextBytes(material);
        return new SdesCrypto(1, suite, material);
    }

    @Setup
    public void setup(Blackhole blackhole) throws IOException {
        var cryptoSuite = SrtpCryptoSuite.valueOf(suite);
        var a = crypto(cryptoSuite, 1);
        var b = crypto(cryptoSuite, 2);
        link = new Link();
        sender = SrtpTransport.sdes(link.left, a, b);
        receiver = SrtpTransport.sdes(link.right, b, a);
        receiver.setRtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)));
        packet = ByteBuffer.allocate(12 + payloadSize + 64);
        payload = new byte[payloadSize];
        new Random(3).nextBytes(payload);
        setupForged();
    }

    @TearDown
    public void tearDown() {
        sender.close();
        receiver.close();
    }

    private ByteBuffer nextPacket() {
        var seq = sequence++ & 0xFFFF;
        timestamp += 3000;
        packet.clear();
        packet.put((byte) 0x80).put((byte) 96).putShort((short) seq).putInt((int) timestamp).putInt(0x11223344)
                .put(payload);
        return packet.flip();
    }

    /// Protects one packet and drops it.
    @Benchmark
    public void protect() throws IOException {
        link.deliver = false;
        sender.sendRtp(nextPacket());
    }

    /// Protects one packet a send history keeps, out of place from its array, and drops it.
    @Benchmark
    public void protectRetained() throws IOException {
        link.deliver = false;
        sender.sendRetainedRtp(nextPacket());
    }

    /// Protects one packet a send history keeps the way a transport without an out-of-place path must: from a copy
    /// of a read-only view, and drops it.
    @Benchmark
    public void protectReadOnly() throws IOException {
        link.deliver = false;
        sender.sendRtp(nextPacket().asReadOnlyBuffer());
    }

    /// Protects one packet and unprotects it at the peer.
    @Benchmark
    public void protectUnprotect() throws IOException {
        link.deliver = true;
        sender.sendRtp(nextPacket());
    }

    /// Protects one packet and unprotects it at the peer behind a 2-byte RFC 4571 length prefix, so the packet does
    /// not start its buffer, as ICE-TCP framing and TURN `ChannelData` hand it over.
    @Benchmark
    public void protectUnprotectFramed() throws IOException {
        link.deliver = true;
        link.frame = true;
        try {
            sender.sendRtp(nextPacket());
        } finally {
            link.frame = false;
        }
    }

    /// A forged packet that fails authentication, on a source the receiver already holds a context for.
    private ByteBuffer forgedKnown;

    /// A forged packet that fails authentication, rewritten with a fresh source for every call.
    private ByteBuffer forgedFresh;

    /// The source of the next fresh forged packet.
    private int forgedSource;

    /// Builds the forged packets; called at the end of [#setup(Blackhole)].
    private void setupForged() throws IOException {
        // one authenticated packet makes 0x11223344 a known source at the receiver
        link.deliver = true;
        sender.sendRtp(nextPacket());
        var forged = new byte[12 + payloadSize + 10];
        new Random(5).nextBytes(forged);
        forged[0] = (byte) 0x80;
        forged[1] = 96;
        forgedKnown = ByteBuffer.wrap(forged.clone()).putInt(8, 0x11223344);
        forgedFresh = ByteBuffer.wrap(forged.clone());
    }

    /// Refuses a forged packet on a known source: the cost of an authentication failure.
    @Benchmark
    public void forgedKnownSource() {
        link.right.receiver.receive(forgedKnown.duplicate(), 0);
    }

    /// Refuses a forged packet on a source never seen, as a flood with random sources sends: no crypto context may be
    /// built for it, so it should cost what [#forgedKnownSource()] costs.
    @Benchmark
    public void forgedFreshSource() {
        forgedFresh.putInt(8, ++forgedSource | 0x80000000);
        link.right.receiver.receive(forgedFresh.duplicate(), 0);
    }
}
