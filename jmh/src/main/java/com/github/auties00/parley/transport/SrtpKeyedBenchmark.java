package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// SRTP protection and unprotection through [SrtpTransport] keyed by the application, with each [SrtpKeying] form,
/// over the in-memory path of [SrtpBenchmark].
///
/// The directional keying must allocate what the SDES-keyed [SrtpBenchmark] does: it is the same transport keyed
/// through the same path. The symmetric and split keyings add the guard's lookups, which take no lock and allocate
/// nothing, so they must allocate the same too.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpKeyedBenchmark {
    @Param({"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    public String suite;

    @Param({"directional", "symmetric", "split"})
    public String keying;

    @Param({"1200"})
    public int payloadSize;

    private SrtpTransport sender;
    private SrtpTransport receiver;
    private SrtpBenchmark.Link link;
    private ByteBuffer packet;
    private ByteBuffer feedback;
    private byte[] payload;
    private int sequence;
    private long timestamp;

    static SrtpMasterKey key(SrtpCryptoSuite suite, long seed) {
        var random = new Random(seed);
        var key = new byte[suite.masterKeyLength()];
        var salt = new byte[suite.masterSaltLength()];
        random.nextBytes(key);
        random.nextBytes(salt);
        return SrtpMasterKey.of(suite, key, salt);
    }

    @Setup
    public void setup(Blackhole blackhole) {
        var cryptoSuite = SrtpCryptoSuite.valueOf(suite);
        var a = key(cryptoSuite, 1);
        var b = key(cryptoSuite, 2);
        var shared = key(cryptoSuite, 3);
        SrtpKeying senderKeying;
        SrtpKeying receiverKeying;
        switch (keying) {
            case "directional" -> {
                senderKeying = SrtpKeying.directional(a, b);
                receiverKeying = SrtpKeying.directional(b, a);
            }
            case "symmetric" -> {
                senderKeying = SrtpKeying.symmetric(shared);
                receiverKeying = SrtpKeying.symmetric(shared);
            }
            case "split" -> {
                senderKeying = SrtpKeying.split(SrtpKeying.directional(a, b), SrtpKeying.symmetric(shared));
                receiverKeying = SrtpKeying.split(SrtpKeying.directional(b, a), SrtpKeying.symmetric(shared));
            }
            default -> throw new IllegalArgumentException(keying);
        }
        link = new SrtpBenchmark.Link();
        sender = SrtpTransport.keyed(link.left, senderKeying, SrtpOptions.DEFAULT);
        receiver = SrtpTransport.keyed(link.right, receiverKeying, SrtpOptions.DEFAULT);
        receiver.setRtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)));
        receiver.setRtcpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 8)));
        packet = ByteBuffer.allocate(12 + payloadSize + 64);
        feedback = ByteBuffer.allocate(12 + 64);
        payload = new byte[payloadSize];
        new Random(3).nextBytes(payload);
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

    /// {@return a picture loss indication sent from SSRC 1, an RTCP-only feedback SSRC}
    private ByteBuffer nextFeedback() {
        feedback.clear();
        feedback.put((byte) 0x81).put((byte) 206).putShort((short) 2).putInt(1).putInt(0x55667788);
        return feedback.flip();
    }

    /// Protects one packet and drops it.
    @Benchmark
    public void protect() throws IOException {
        link.deliver = false;
        sender.sendRtp(nextPacket());
    }

    /// Protects one packet and unprotects it at the peer.
    @Benchmark
    public void protectUnprotect() throws IOException {
        link.deliver = true;
        sender.sendRtp(nextPacket());
    }

    /// Protects one RTCP feedback packet from an RTCP-only SSRC and unprotects it at the peer.
    @Benchmark
    public void protectUnprotectRtcp() throws IOException {
        link.deliver = true;
        sender.sendRtcp(nextFeedback());
    }
}
