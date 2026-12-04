package com.github.auties00.parley.transport;

import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// Forged SRTP packets refused by an SDES-keyed [SrtpTransport] whose crypto lines carry a key-derivation rate, next
/// to the same forgeries without one.
///
/// A forged packet names its index before it is authenticated, so with a rate one whose sequence number lands in
/// another key-derivation interval must not make the receiver derive that interval's session keys for each forgery,
/// nor make the genuine stream derive its own keys again afterwards: with `kdr=14` every benchmark should cost and
/// allocate what it does with `kdr=0`. A forgery `2^14` sequence numbers past the genuine stream lands, by the
/// receiver's index guess, in the interval after the genuine one.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpKdrForgeryBenchmark {
    @Param({"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    public String suite;

    /// The `KDR` session parameter, `0` for none: the keys then change every `2^kdr` packets.
    @Param({"0", "14"})
    public int kdr;

    private static final int PAYLOAD_SIZE = 160;
    private static final int SSRC = 0x11223344;

    private SrtpTransport sender;
    private SrtpTransport receiver;
    private SrtpBenchmark.Link link;
    private ByteBuffer packet;
    private byte[] payload;
    private int sequence;
    private long timestamp;
    /// A forged packet on the genuine source, its sequence number set before each delivery.
    private ByteBuffer forged;
    /// A forged packet rewritten with a fresh source for every delivery.
    private ByteBuffer forgedFresh;
    private int forgedSource;
    /// Which interval the next alternating forgery lands in: `0` the genuine one, `1` the next.
    private int forgedRound;

    @Setup
    public void setup(Blackhole blackhole) throws IOException {
        var cryptoSuite = SrtpCryptoSuite.valueOf(suite);
        var a = crypto(cryptoSuite, 1);
        var b = crypto(cryptoSuite, 2);
        link = new SrtpBenchmark.Link();
        sender = SrtpTransport.sdes(link.left, a, b);
        receiver = SrtpTransport.sdes(link.right, b, a);
        receiver.setRtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)));
        packet = ByteBuffer.allocate(12 + PAYLOAD_SIZE + 64);
        payload = new byte[PAYLOAD_SIZE];
        new Random(3).nextBytes(payload);
        // one authenticated packet makes SSRC a known source at the receiver
        link.deliver = true;
        sender.sendRtp(nextPacket());
        var bytes = new byte[12 + PAYLOAD_SIZE + 16];
        new Random(5).nextBytes(bytes);
        bytes[0] = (byte) 0x80;
        bytes[1] = 111;
        forged = ByteBuffer.wrap(bytes.clone()).putInt(8, SSRC);
        forgedFresh = ByteBuffer.wrap(bytes.clone()).putShort(2, (short) (sequence + (1 << 14)));
    }

    private SdesCrypto crypto(SrtpCryptoSuite suite, long seed) {
        var material = new byte[suite.masterKeyLength() + suite.masterSaltLength()];
        new Random(seed).nextBytes(material);
        return new SdesCrypto(1, suite, material, kdr == 0 ? List.of() : List.of("KDR=" + kdr));
    }

    @TearDown
    public void tearDown() {
        sender.close();
        receiver.close();
    }

    private ByteBuffer nextPacket() {
        var seq = sequence++ & 0xFFFF;
        timestamp += 960;
        packet.clear();
        packet.put((byte) 0x80).put((byte) 111).putShort((short) seq).putInt((int) timestamp).putInt(SSRC)
                .put(payload);
        return packet.flip();
    }

    /// Delivers the forged packet on the genuine source, `offset` sequence numbers past the genuine stream.
    private void deliverForged(int offset) {
        forged.putShort(2, (short) (sequence + offset));
        link.right.receiver.receive(forged.duplicate(), 0);
    }

    /// Refuses forged packets on the genuine source that alternate between the genuine stream's key-derivation
    /// interval and the next one.
    @Benchmark
    public void forgedAlternatingIntervals() {
        forgedRound ^= 1;
        deliverForged(forgedRound << 14);
    }

    /// Refuses a forged packet in the next key-derivation interval on a source never seen, as a flood with random
    /// sources sends: no crypto context may be built for it.
    @Benchmark
    public void forgedFreshSource() {
        forgedFresh.putInt(8, ++forgedSource | 0x80000000);
        link.right.receiver.receive(forgedFresh.duplicate(), 0);
    }

    /// Protects and unprotects one genuine packet, then refuses a forged one in the next interval: the forgery must
    /// not make the genuine stream's next packet derive its keys again.
    @Benchmark
    public void genuineBetweenForgeries() throws IOException {
        link.deliver = true;
        sender.sendRtp(nextPacket());
        deliverForged(1 << 14);
    }
}
