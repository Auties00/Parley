package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// SRTP protection and unprotection through [SrtpTransport] around a
/// [rekey][SrtpTransport#rekey(SrtpKeying, Duration)], over the in-memory path of [SrtpBenchmark], with a receiver
/// keyed directionally or per source through a resolver, which received the stream before the rekey.
///
/// `traffic` chooses what the receiver gets: `unchanged`, a stream no rekey touched, the reference; `newKey`, the
/// stream after both sides rekeyed without a grace, the steady state once its context moved and the replaced key was
/// wiped; `oldKeyInGrace`, the stream still under the replaced key while the receiver's grace runs, which the receiver
/// authenticates under the replaced key it then prefers. None of them may allocate per packet beyond what the
/// unchanged stream does: the rekey moves contexts once, at their next packet, and the grace keeps the replaced
/// session keys rather than deriving them per packet.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpRekeyBenchmark {
    /// The suite; named so it sorts first among the parameters, which lets the allocation gate hold the AES-CM runs,
    /// whose allocation is deterministic, to the strict limit and the AES-GCM ones, whose JDK cipher's is not, to the
    /// relative one.
    @Param({"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    public String cipherSuite;

    @Param({"directional", "perSource"})
    public String keying;

    @Param({"unchanged", "newKey", "oldKeyInGrace"})
    public String traffic;

    private static final long SSRC = 0x11223344L;

    /// The packets the stream carries before the rekey, so the receiver holds a context to move.
    private static final int PACKETS_BEFORE = 16;

    private SrtpTransport sender;
    private SrtpTransport receiver;
    private SrtpBenchmark.Link link;
    private ByteBuffer packet;
    private byte[] payload;
    private int sequence;
    private long timestamp;

    @Setup
    public void setup(Blackhole blackhole) throws IOException {
        var suite = SrtpCryptoSuite.valueOf(cipherSuite);
        var a = SrtpKeyedBenchmark.key(suite, 1);
        var b = SrtpKeyedBenchmark.key(suite, 2);
        var a2 = SrtpKeyedBenchmark.key(suite, 3);
        var b2 = SrtpKeyedBenchmark.key(suite, 4);
        link = new SrtpBenchmark.Link();
        sender = SrtpTransport.keyed(link.left, SrtpKeying.directional(a, b), SrtpOptions.DEFAULT);
        receiver = SrtpTransport.keyed(link.right, receiverKeying(b, a), SrtpOptions.DEFAULT);
        receiver.setRtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)));
        packet = ByteBuffer.allocate(12 + 1200 + 64);
        payload = new byte[1200];
        new Random(3).nextBytes(payload);
        link.deliver = true;
        for (var index = 0; index < PACKETS_BEFORE; index++) {
            sender.sendRtp(nextPacket());
        }
        switch (traffic) {
            case "unchanged" -> {
            }
            case "newKey" -> {
                receiver.rekey(receiverKeying(b2, a2), Duration.ZERO);
                sender.rekey(SrtpKeying.directional(a2, b2), Duration.ZERO);
            }
            case "oldKeyInGrace" -> receiver.rekey(receiverKeying(b2, a2), Duration.ofDays(1));
            default -> throw new IllegalArgumentException(traffic);
        }
        // the first packets after the rekey move the stream's context
        for (var index = 0; index < PACKETS_BEFORE; index++) {
            sender.sendRtp(nextPacket());
        }
        if (receiver.statistics().authenticationFailures() != 0) {
            throw new IllegalStateException("the receiver refused the stream's packets");
        }
    }

    /// {@return the receiver's keying under the local key `local`, with `remote` the sender's key}
    private SrtpKeying receiverKeying(SrtpMasterKey local, SrtpMasterKey remote) {
        return switch (keying) {
            case "directional" -> SrtpKeying.directional(local, remote);
            case "perSource" -> SrtpKeying.perSource(local, ssrc -> ssrc == SSRC ? remote : null);
            default -> throw new IllegalArgumentException(keying);
        };
    }

    @TearDown
    public void tearDown() {
        var refused = receiver.statistics().authenticationFailures() + receiver.statistics().replayedPackets();
        sender.close();
        receiver.close();
        if (refused != 0) {
            throw new IllegalStateException("the receiver refused " + refused + " of the stream's packets");
        }
    }

    private ByteBuffer nextPacket() {
        var seq = sequence++ & 0xFFFF;
        timestamp += 3000;
        packet.clear();
        packet.put((byte) 0x80).put((byte) 96).putShort((short) seq).putInt((int) timestamp).putInt((int) SSRC)
                .put(payload);
        return packet.flip();
    }

    /// Protects one packet and unprotects it at the peer.
    @Benchmark
    public void protectUnprotect() throws IOException {
        sender.sendRtp(nextPacket());
    }
}
