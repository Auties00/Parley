package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpIndexListener;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// SRTP protection and unprotection through [SrtpTransport] with each per-packet feature of the advanced keying on
/// both sides, over the in-memory path of [SrtpBenchmark]: an index listener, and a packet hook that appends and strips
/// an 8-byte trailer. [SrtpRekeyBenchmark] covers the receiver keyed per source, which only unprotection exercises.
///
/// Neither may allocate per packet: the listener takes primitives, and the hook works on absolute indexes of the
/// buffer it is handed. So each must allocate what the directional keying of [SrtpKeyedBenchmark] does.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpKeyingFeaturesBenchmark {
    /// The suite; named so it sorts first among the parameters, which lets the allocation gate hold the AES-CM runs,
    /// whose allocation is deterministic, to the strict limit and the AES-GCM ones, whose JDK cipher's is not, to the
    /// relative one.
    @Param({"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    public String cipherSuite;

    @Param({"indexListener", "packetHook"})
    public String feature;

    @Param({"1200"})
    public int payloadSize;

    private static final long SSRC = 0x11223344L;

    private SrtpTransport sender;
    private SrtpTransport receiver;
    private SrtpBenchmark.Link link;
    private ByteBuffer packet;
    private byte[] payload;
    private int sequence;
    private long timestamp;

    /// Sums what the listener is told, so its calls are not optimized away.
    static final class SummingListener implements SrtpIndexListener {
        long sum;

        @Override
        public void onRtp(long ssrc, long index, boolean outbound) {
            sum += index ^ ssrc;
        }

        @Override
        public void onRtcp(long ssrc, int index, boolean outbound) {
            sum += index;
        }
    }

    /// Appends a counter and strips it again.
    static final class TrailerHook implements SrtpPacketHook {
        long next;
        long last;

        @Override
        public int extraTailroom() {
            return 8;
        }

        @Override
        public int afterProtect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            buffer.putLong(offset + length, next++);
            return length + 8;
        }

        @Override
        public int beforeUnprotect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            last = buffer.getLong(offset + length - 8);
            return length - 8;
        }
    }

    @Setup
    public void setup(Blackhole blackhole) {
        var cryptoSuite = SrtpCryptoSuite.valueOf(cipherSuite);
        var a = SrtpKeyedBenchmark.key(cryptoSuite, 1);
        var b = SrtpKeyedBenchmark.key(cryptoSuite, 2);
        var senderOptions = SrtpOptions.DEFAULT;
        var receiverOptions = SrtpOptions.DEFAULT;
        switch (feature) {
            case "indexListener" -> {
                senderOptions = senderOptions.withIndexListener(new SummingListener());
                receiverOptions = receiverOptions.withIndexListener(new SummingListener());
            }
            case "packetHook" -> {
                var hook = new TrailerHook();
                senderOptions = senderOptions.withPacketHook(hook);
                receiverOptions = receiverOptions.withPacketHook(hook);
            }
            default -> throw new IllegalArgumentException(feature);
        }
        link = new SrtpBenchmark.Link();
        sender = SrtpTransport.keyed(link.left, SrtpKeying.directional(a, b), senderOptions);
        receiver = SrtpTransport.keyed(link.right, SrtpKeying.directional(b, a), receiverOptions);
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
        timestamp += 3000;
        packet.clear();
        packet.put((byte) 0x80).put((byte) 96).putShort((short) seq).putInt((int) timestamp).putInt((int) SSRC)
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
