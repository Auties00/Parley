package com.github.auties00.parley.transport;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The retirement of an SRTP send source after an SSRC collision, at the transport and in its send index guard: a
/// retired SSRC sends nothing more on RTP or RTCP, the other SSRCs go on, and the guard's open-addressing table keeps
/// finding every SSRC it still holds after any sequence of removals, those whose probe runs wrap around the table
/// among them. The guard is what keeps two packets from being protected under one index (RFC 3711 section 9.1,
/// RFC 7714 section 14.1); the model test drives it from a fixed seed against a plain set.
@DisplayName("SRTP send source retirement")
@Timeout(60)
class SrtpRetireTest {
    /// A protected packet whose last bytes, the tag the guard keeps, encode `tag`.
    private static ByteBuffer tagged(long tag) {
        return ByteBuffer.allocate(24).putLong(16, tag);
    }

    /// {@return whether the guard still holds a record of `ssrc`}: an index it committed comes back as a repeat,
    /// where a forgotten SSRC starts afresh
    private static boolean holds(SrtpSendIndexGuard guard, long ssrc) {
        var admission = guard.admit(ByteBuffer.wrap(SrtpTransportTest.rtp(ssrc, 100, 0)), 0);
        if (admission == SrtpSendIndexGuard.Admission.NEW) {
            // undo the probe: the source was created by it
            guard.remove(ssrc);
            return false;
        }
        guard.matches(tagged(ssrc));
        return true;
    }

    /// Records index 100 of `ssrc` in the guard.
    private static void record(SrtpSendIndexGuard guard, long ssrc) {
        assertEquals(SrtpSendIndexGuard.Admission.NEW, guard.admit(ByteBuffer.wrap(SrtpTransportTest.rtp(ssrc, 100, 0)), 0));
        guard.commit(tagged(ssrc));
    }

    @Test
    @DisplayName("the guard finds every SSRC it holds after any sequence of insertions and removals")
    void guardModel() {
        var random = FuzzInputs.random(0x5EED_0012L);
        for (var round = 0; round < FuzzInputs.iterations(200); round++) {
            var guard = new SrtpSendIndexGuard(10);
            var model = new HashSet<Long>();
            // a small pool of SSRCs, so probe runs collide, grow the table and wrap around its end
            var pool = new ArrayList<Long>();
            var poolSize = 4 + random.nextInt(60);
            for (var index = 0; index < poolSize; index++) {
                pool.add(random.nextLong(1L << 32));
            }
            for (var step = 0; step < 400; step++) {
                var ssrc = pool.get(random.nextInt(pool.size()));
                if (random.nextInt(3) == 0 || model.contains(ssrc) && random.nextBoolean()) {
                    guard.remove(ssrc);
                    model.remove(ssrc);
                } else if (!model.contains(ssrc)) {
                    record(guard, ssrc);
                    model.add(ssrc);
                }
                assertEquals(model.size(), guard.size(), "size after step " + step);
            }
            for (var ssrc : pool) {
                assertEquals(model.contains(ssrc), holds(guard, ssrc), "SSRC " + ssrc + " in round " + round);
            }
        }
    }

    @Test
    @DisplayName("a removal in the middle of a wrapped probe run leaves the rest of the run reachable")
    void guardWrappedRun() {
        // with 8 slots and at most 3 sources the table does not grow; 100 random SSRCs give many runs that wrap
        var random = FuzzInputs.random(0x5EED_0013L);
        for (var round = 0; round < FuzzInputs.iterations(2_000); round++) {
            var guard = new SrtpSendIndexGuard(4);
            var ssrcs = new long[]{random.nextLong(1L << 32), random.nextLong(1L << 32), random.nextLong(1L << 32)};
            for (var ssrc : ssrcs) {
                record(guard, ssrc);
            }
            var removed = random.nextInt(3);
            guard.remove(ssrcs[removed]);
            for (var index = 0; index < 3; index++) {
                assertEquals(index != removed, holds(guard, ssrcs[index]), "round " + round);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("a retired SSRC sends neither RTP nor RTCP, and the other SSRCs go on")
    void retiredSourceRefused(SrtpCryptoSuite suite) throws Exception {
        try (var pair = SrtpTransportTest.Pair.sdes(suite, SrtpOptions.DEFAULT)) {
            var retired = 0x1111L;
            var kept = new long[]{0x2222L, 0x3333L, 0x4444L};
            pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(retired, 1, 40)));
            for (var ssrc : kept) {
                pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(ssrc, 1, 40)));
            }
            for (var index = 0; index < 1 + kept.length; index++) {
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
            pair.left().retireSendSource(retired);
            pair.left().retireSendSource(retired);
            var rtp = assertThrows(IOException.class,
                    () -> pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(retired, 2, 40))));
            assertTrue(rtp.getMessage().contains("retired"), rtp.getMessage());
            assertThrows(IOException.class,
                    () -> pair.left().sendRtcp(ByteBuffer.wrap(SrtpTransportTest.senderReport(retired))));
            for (var sequence = 2; sequence < 50; sequence++) {
                for (var ssrc : kept) {
                    pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(ssrc, sequence, 40)));
                }
            }
            for (var index = 0; index < 48 * kept.length; index++) {
                var packet = pair.rtpAtRight().poll(5, TimeUnit.SECONDS);
                assertNotNull(packet, "a kept SSRC stopped after " + index + " packets");
                assertTrue(ByteBuffer.wrap(packet).getInt(8) != (int) retired, "the retired SSRC got through");
            }
            pair.left().sendRtcp(ByteBuffer.wrap(SrtpTransportTest.senderReport(kept[0])));
            assertNotNull(pair.rtcpAtRight().poll(5, TimeUnit.SECONDS));
            assertThrows(IllegalArgumentException.class, () -> pair.left().retireSendSource(-1));
            assertThrows(IllegalArgumentException.class, () -> pair.left().retireSendSource(1L << 32));
        }
    }
}
