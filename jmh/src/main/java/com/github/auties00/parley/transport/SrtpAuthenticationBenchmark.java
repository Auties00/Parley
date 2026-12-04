package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// SRTP protection and unprotection with AES-CM and HMAC-SHA1 through [SrtpTransport] on each of the SRTP library's
/// SHA-1 engines, at an audio and a video packet size.
///
/// The library picks its engine once per process from the system property `com.github.auties00.srtp.sha1`, and JMH
/// runs every parameter combination in a fork of its own, so [#setup(Blackhole)] sets the property before the first
/// transport is built. The `builtin` engine keeps the HMAC states after the padded keys and should cost two SHA-1
/// blocks less per packet in each direction than the `jdk` one where the JDK's SHA-1 is not compiled to SHA
/// instructions; where it is, the `jdk` engine is the faster one, which is why the library chooses it there.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpAuthenticationBenchmark {
    @Param({"builtin", "jdk"})
    public String sha1;

    @Param({"160", "1200"})
    public int payloadSize;

    private SrtpTransport sender;
    private SrtpTransport receiver;
    private SrtpBenchmark.Link link;
    private ByteBuffer packet;
    private byte[] payload;
    private int sequence;
    private long timestamp;

    @Setup
    public void setup(Blackhole blackhole) throws IOException {
        System.setProperty("com.github.auties00.srtp.sha1", sha1);
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var a = SrtpBenchmark.crypto(suite, 1);
        var b = SrtpBenchmark.crypto(suite, 2);
        link = new SrtpBenchmark.Link();
        sender = SrtpTransport.sdes(link.left, a, b);
        receiver = SrtpTransport.sdes(link.right, b, a);
        receiver.setRtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)));
        packet = ByteBuffer.allocate(12 + payloadSize + 64);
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
        timestamp += 960;
        packet.clear();
        packet.put((byte) 0x80).put((byte) 111).putShort((short) seq).putInt((int) timestamp).putInt(0x11223344)
                .put(payload);
        return packet.flip();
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
}
