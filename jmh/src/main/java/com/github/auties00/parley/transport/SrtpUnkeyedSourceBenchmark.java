package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// SRTP protection and unprotection through [SrtpTransport] keyed per source, after a
/// [rekey][SrtpTransport#rekey(SrtpKeying, Duration)] whose resolver left some sources unkeyed, over the in-memory path
/// of [SrtpBenchmark]: every received packet then checks whether its source is one the rekey left unkeyed, and asks
/// the resolver again for one that is, at most once per retry interval.
///
/// `source` chooses the measured stream: `keyed`, a source the rekey moved to its new key, received beside
/// [#UNKEYED_SOURCES] sources the rekey left unkeyed, whose packets pay the lookup among them and must authenticate;
/// `unkeyed`, one of those sources still sending, whose packets pay the lookup, the retry interval's check and the
/// resolver's answer when the interval is over, and must all be refused, the cost a flood from a source the key
/// management stopped keying imposes. Neither may allocate per packet beyond what [SrtpRekeyBenchmark]'s streams do.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpUnkeyedSourceBenchmark {
    /// The suite; named so it sorts first among the parameters, which lets the allocation gate hold the AES-CM runs,
    /// whose allocation is deterministic, to the strict limit and the AES-GCM ones, whose JDK cipher's is not, to the
    /// relative one.
    @Param({"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    public String cipherSuite;

    @Param({"keyed", "unkeyed"})
    public String source;

    /// The source the rekey keeps keyed.
    private static final long KEYED_SSRC = 0x11223344L;

    /// The first of the sources the rekey leaves unkeyed, which follow it one apart.
    private static final long FIRST_UNKEYED_SSRC = 0x55667700L;

    /// The sources the rekey leaves unkeyed.
    private static final int UNKEYED_SOURCES = 16;

    /// The packets each source carries before the rekey, so the receiver holds a context for it.
    private static final int PACKETS_BEFORE = 16;

    private SrtpTransport sender;
    private SrtpTransport receiver;
    private ByteBuffer packet;
    private byte[] payload;
    private int sequence;
    private long timestamp;
    private long ssrc;
    private long refusedBefore;
    private long deliveredBefore;

    @Setup
    public void setup(Blackhole blackhole) throws IOException {
        var suite = SrtpCryptoSuite.valueOf(cipherSuite);
        var a = SrtpKeyedBenchmark.key(suite, 1);
        var b = SrtpKeyedBenchmark.key(suite, 2);
        var a2 = SrtpKeyedBenchmark.key(suite, 3);
        var b2 = SrtpKeyedBenchmark.key(suite, 4);
        var link = new SrtpBenchmark.Link();
        sender = SrtpTransport.keyed(link.left, SrtpKeying.directional(a, b), SrtpOptions.DEFAULT);
        // before the rekey every source shares the sender's key
        receiver = SrtpTransport.keyed(link.right, SrtpKeying.perSource(b, _ -> a), SrtpOptions.DEFAULT);
        receiver.setRtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)));
        packet = ByteBuffer.allocate(12 + 1200 + 64);
        payload = new byte[1200];
        new Random(3).nextBytes(payload);
        link.deliver = true;
        for (var index = 0; index < PACKETS_BEFORE; index++) {
            sender.sendRtp(nextPacket(KEYED_SSRC));
            for (var other = 0; other < UNKEYED_SOURCES; other++) {
                sender.sendRtp(nextPacket(FIRST_UNKEYED_SSRC + other));
            }
        }
        if (receiver.statistics().authenticationFailures() != 0) {
            throw new IllegalStateException("the receiver refused packets before the rekey");
        }
        // the key management keeps only one source
        receiver.rekey(SrtpKeying.perSource(b2, ssrc -> ssrc == KEYED_SSRC ? a2 : null), Duration.ZERO);
        sender.rekey(SrtpKeying.directional(a2, b2), Duration.ZERO);
        ssrc = switch (source) {
            case "keyed" -> KEYED_SSRC;
            case "unkeyed" -> FIRST_UNKEYED_SSRC + UNKEYED_SOURCES / 2;
            default -> throw new IllegalArgumentException(source);
        };
        // the first packets after the rekey move the keyed stream's context
        for (var index = 0; index < PACKETS_BEFORE; index++) {
            sender.sendRtp(nextPacket(ssrc));
        }
        refusedBefore = refused();
        deliveredBefore = receiver.statistics().rtpPacketsReceived();
        if (source.equals("keyed") ? refusedBefore != 0 : refusedBefore != PACKETS_BEFORE) {
            throw new IllegalStateException("the receiver refused " + refusedBefore + " packets after the rekey");
        }
    }

    @TearDown
    public void tearDown() {
        var refused = refused() - refusedBefore;
        var delivered = receiver.statistics().rtpPacketsReceived() - deliveredBefore;
        sender.close();
        receiver.close();
        if (source.equals("keyed") ? refused != 0 : delivered != 0) {
            throw new IllegalStateException("the receiver refused " + refused + " and delivered " + delivered
                    + " of the " + source + " stream's packets");
        }
    }

    /// {@return the packets the receiver refused as forged or replayed}
    private long refused() {
        return receiver.statistics().authenticationFailures() + receiver.statistics().replayedPackets();
    }

    private ByteBuffer nextPacket(long ssrc) {
        var seq = sequence++ & 0xFFFF;
        timestamp += 3000;
        packet.clear();
        packet.put((byte) 0x80).put((byte) 96).putShort((short) seq).putInt((int) timestamp).putInt((int) ssrc)
                .put(payload);
        return packet.flip();
    }

    /// Protects one packet of the measured source and unprotects it at the peer.
    @Benchmark
    public void protectUnprotect() throws IOException {
        sender.sendRtp(nextPacket(ssrc));
    }
}
