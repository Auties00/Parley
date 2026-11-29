package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Drives the race between [SrtpTransport]'s striped unprotection and the eviction of the bounded inbound protection:
/// one reader thread unprotects a burst of one SSRC while another, on another unprotect stripe, admits enough new SSRCs
/// into a full receiver to evict it, then every packet of the burst the receiver delivered is replayed. A packet that
/// was being authenticated while its source was evicted must still be refused as a replay after the source resumes
/// (RFC 3711 section 3.3.2); the SRTP library before its eviction-race fix accepted such replays. The race is
/// timing-dependent, so the suite runs many trials, each with a fresh receiver filled to its source limit; the limit is
/// a few sources rather than [SrtpTransport#MAX_INBOUND_SOURCES], so that an eviction is short enough for the race to
/// be hit (before the fix, a few dozen replays across the trials).
@DisplayName("SrtpTransport eviction under concurrent unprotection")
class SrtpEvictionRaceTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
    private static final int BOUND = 8;
    private static final int TRIALS = 3_000;
    private static final int BURST = 64;
    private static final int ADMISSIONS = 24;
    // stripe 1 of the receiver's unprotect locks; every other SSRC sits on another stripe, so the two threads race
    private static final long RACED = 0x1;

    @ParameterizedTest(name = "rtcp = {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("refuses as a replay a packet accepted while an admission on another stripe evicted its source")
    void noReplayAcrossConcurrentEviction(boolean rtcp) throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 29);
        var wire = new SrtpConcurrencyTest.Capture();
        var sender = SrtpTransport.sdes(wire, keys.first(SUITE), keys.second(SUITE));
        var raced = new ArrayList<byte[]>(BURST + 1);
        for (var sequence = 0; sequence <= BURST; sequence++) {
            raced.add(send(sender, wire, rtcp, RACED, sequence));
        }
        var fresh = new ArrayList<byte[]>(BOUND - 1 + ADMISSIONS);
        for (var ssrc = 0x10000L; fresh.size() < BOUND - 1 + ADMISSIONS; ssrc++) {
            if ((ssrc & 15) != (RACED & 15)) {
                fresh.add(send(sender, wire, rtcp, ssrc, 0));
            }
        }
        sender.close();
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            var replays = 0;
            for (var trial = 0; trial < TRIALS; trial++) {
                var path = new SrtpConcurrencyTest.Capture();
                var receiver = SrtpTransport.sdes(path, keys.second(SUITE), keys.first(SUITE),
                        SrtpOptions.DEFAULT, BOUND);
                try {
                    var delivered = new AtomicInteger();
                    if (rtcp) {
                        receiver.setRtcpReceiver((packet, _) -> count(packet, 4, delivered));
                    } else {
                        receiver.setRtpReceiver((packet, _) -> count(packet, 8, delivered));
                    }
                    receive(path, raced.getFirst());
                    for (var index = 0; index < BOUND - 1; index++) {
                        receive(path, fresh.get(index));
                    }
                    assertEquals(BOUND, receiver.inboundSourceCount());
                    var accepted = new boolean[BURST + 1];
                    var start = new CyclicBarrier(2);
                    Future<?> burst = pool.submit(() -> {
                        start.await();
                        for (var offset = 1; offset <= BURST; offset++) {
                            var before = delivered.get();
                            receive(path, raced.get(offset));
                            accepted[offset] = delivered.get() != before;
                        }
                        return null;
                    });
                    Future<?> admissions = pool.submit(() -> {
                        start.await();
                        for (var index = BOUND - 1; index < fresh.size(); index++) {
                            receive(path, fresh.get(index));
                        }
                        return null;
                    });
                    burst.get();
                    admissions.get();
                    for (var offset = 1; offset <= BURST; offset++) {
                        if (accepted[offset]) {
                            var before = delivered.get();
                            receive(path, raced.get(offset));
                            if (delivered.get() != before) {
                                replays++;
                            }
                        }
                    }
                } finally {
                    receiver.close();
                }
            }
            assertEquals(0, replays, "replays accepted across " + TRIALS + " trials");
        } finally {
            pool.shutdownNow();
        }
    }

    /// Protects one packet of `ssrc` and returns its bytes on the wire.
    private static byte[] send(SrtpTransport sender, SrtpConcurrencyTest.Capture wire, boolean rtcp, long ssrc,
                               int sequence) throws Exception {
        if (rtcp) {
            sender.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(ssrc),
                    sender.protectionOverhead()));
        } else {
            sender.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(ssrc, sequence, 20),
                    sender.protectionOverhead()));
        }
        List<byte[]> sent = wire.sent;
        return sent.getLast();
    }

    /// Hands a copy of a wire packet to the receiver, as a reader thread would.
    private static void receive(SrtpConcurrencyTest.Capture path, byte[] packet) {
        path.receiver.receive(ByteBuffer.wrap(packet.clone()), System.nanoTime());
    }

    /// Counts a delivered packet of the raced SSRC, whose SSRC starts at `offset`.
    private static void count(ByteBuffer packet, int offset, AtomicInteger delivered) {
        if ((packet.getInt(packet.position() + offset) & 0xFFFFFFFFL) == RACED) {
            delivered.incrementAndGet();
        }
    }
}
