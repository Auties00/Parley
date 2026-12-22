package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpErrorStatus;
import com.github.auties00.srtp.SrtpIndexListener;
import com.github.auties00.srtp.SrtpPacket;
import com.github.auties00.srtp.SrtpTransformer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static com.github.auties00.parley.transport.SrtpKeyedTest.key;
import static com.github.auties00.parley.transport.SrtpTransportTest.rtp;
import static com.github.auties00.parley.transport.SrtpTransportTest.senderReport;
import static com.github.auties00.parley.transport.SrtpTransportTest.withTailroom;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the [index listener][SrtpOptions#indexListener()], [SrtpTransport#rtpIndex(long, boolean)] and
/// [SrtpTransport#rtcpIndex(long, boolean)] against the indexes the srtp library computes for the same packets, and
/// the rollover seeding of [SrtpTransport#seedRollover(long, long)] and [SrtpTransport#seedSendRollover(long, long)].
@DisplayName("SrtpTransport indexes and rollover counters")
class SrtpIndexTest {
    private static final long SSRC = 0x5EED5EEDL;

    /// One transformed packet as a listener saw it.
    record Event(long ssrc, long index, boolean outbound, boolean rtcp) {
    }

    /// A listener that records every event.
    static final class Recorder implements SrtpIndexListener {
        final List<Event> events = new CopyOnWriteArrayList<>();

        @Override
        public void onRtp(long ssrc, long index, boolean outbound) {
            events.add(new Event(ssrc, index, outbound, false));
        }

        @Override
        public void onRtcp(long ssrc, int index, boolean outbound) {
            events.add(new Event(ssrc, index, outbound, true));
        }

        List<Long> indexes(boolean outbound, boolean rtcp) {
            return events.stream().filter(event -> event.outbound() == outbound && event.rtcp() == rtcp)
                    .map(Event::index).toList();
        }
    }

    /// Two transports over synchronous wires with a recorder each.
    record Peers(SrtpTransport left, SrtpTransport right, Recorder atLeft, Recorder atRight, AtomicLong received)
            implements AutoCloseable {
        static Peers of(SrtpCryptoSuite suite) {
            var wireA = new SyncWire();
            var wireB = new SyncWire();
            SyncWire.connect(wireA, wireB);
            var atLeft = new Recorder();
            var atRight = new Recorder();
            var left = SrtpTransport.keyed(wireA, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                    SrtpOptions.DEFAULT.withIndexListener(atLeft));
            var right = SrtpTransport.keyed(wireB, SrtpKeying.directional(key(suite, 2), key(suite, 1)),
                    SrtpOptions.DEFAULT.withIndexListener(atRight));
            var received = new AtomicLong();
            right.setRtpReceiver((_, _) -> received.incrementAndGet());
            right.setRtcpReceiver((_, _) -> received.incrementAndGet());
            return new Peers(left, right, atLeft, atRight, received);
        }

        @Override
        public void close() {
            left.close();
            right.close();
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32",
            "AEAD_AES_128_GCM"})
    @DisplayName("reports the indexes the srtp library computes, across a sequence number wrap, both ways")
    void listenerMatchesSrtp(SrtpCryptoSuite suite) throws Exception {
        try (var peers = Peers.of(suite);
             var reference = new SrtpTransformer(key(suite, 1).key(), key(suite, 1).salt(), suite)) {
            var referenceRecorder = new Recorder();
            reference.setIndexListener(referenceRecorder);
            for (var sequence = 65530; sequence < 65542; sequence++) {
                var packet = rtp(SSRC, sequence, 50);
                peers.left().sendRtp(withTailroom(packet, 64));
                assertEquals(SrtpErrorStatus.OK, reference.protectRtp(new SrtpPacket(withTailroom(packet, 64))));
            }
            for (var report = 0; report < 3; report++) {
                var packet = senderReport(SSRC);
                peers.left().sendRtcp(withTailroom(packet, 64));
                assertEquals(SrtpErrorStatus.OK, reference.protectRtcp(new SrtpPacket(withTailroom(packet, 64))));
            }
            assertEquals(15, peers.received().get());
            var expected = new ArrayList<Long>();
            for (var sequence = 65530L; sequence < 65542; sequence++) {
                expected.add(sequence);
            }
            assertEquals(expected, referenceRecorder.indexes(true, false));
            assertEquals(expected, peers.atLeft().indexes(true, false));
            assertEquals(expected, peers.atRight().indexes(false, false));
            assertEquals(referenceRecorder.indexes(true, true), peers.atLeft().indexes(true, true));
            assertEquals(referenceRecorder.indexes(true, true), peers.atRight().indexes(false, true));
            assertTrue(peers.atLeft().events.stream().allMatch(event -> event.ssrc() == SSRC));
            assertEquals(reference.rtpIndex(SSRC), peers.left().rtpIndex(SSRC, true));
            assertEquals(65541L, peers.right().rtpIndex(SSRC, false));
            assertEquals(reference.rtcpIndex(SSRC), peers.left().rtcpIndex(SSRC, true));
            assertEquals(reference.rtcpIndex(SSRC), peers.right().rtcpIndex(SSRC, false));
            assertEquals(-1, peers.left().rtpIndex(SSRC, false));
            assertEquals(-1, peers.right().rtpIndex(0x1234, false));
        }
    }

    @Test
    @DisplayName("reports nothing for a packet that fails, and no index once closed")
    void failuresAndClose() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var wire = new SyncWire();
        var recorder = new Recorder();
        var transport = SrtpTransport.keyed(wire, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                SrtpOptions.DEFAULT.withIndexListener(recorder));
        var forged = withTailroom(rtp(SSRC, 1, 30), 64);
        forged.limit(forged.limit() + 10);
        wire.deliver(SrtpTransportTest.bytes(forged));
        assertEquals(1, transport.statistics().authenticationFailures());
        assertEquals(List.of(), recorder.events);
        transport.sendRtp(withTailroom(rtp(SSRC, 1, 30), 64));
        assertEquals(1, transport.rtpIndex(SSRC, true));
        transport.close();
        assertEquals(-1, transport.rtpIndex(SSRC, true));
        assertThrows(IllegalArgumentException.class, () -> transport.rtpIndex(-1, true));
        assertThrows(IllegalArgumentException.class, () -> transport.rtcpIndex(1L << 32, false));
    }

    @Test
    @DisplayName("contains a listener that throws: the packet is still sent and recorded by the send index guard, or "
            + "delivered")
    void throwingListener() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var throwing = new SrtpIndexListener() {
            final AtomicLong calls = new AtomicLong();

            @Override
            public void onRtp(long ssrc, long index, boolean outbound) {
                calls.incrementAndGet();
                throw new IllegalStateException("listener failure");
            }

            @Override
            public void onRtcp(long ssrc, int index, boolean outbound) {
                calls.incrementAndGet();
                throw new IllegalStateException("listener failure");
            }
        };
        var wireA = new SyncWire();
        var wireB = new SyncWire();
        SyncWire.connect(wireA, wireB);
        var options = SrtpOptions.DEFAULT.withIndexListener(throwing);
        try (var left = SrtpTransport.keyed(wireA, SrtpKeying.directional(key(suite, 1), key(suite, 2)), options);
             var right = SrtpTransport.keyed(wireB, SrtpKeying.directional(key(suite, 2), key(suite, 1)), options)) {
            var received = new AtomicLong();
            right.setRtpReceiver((_, _) -> received.incrementAndGet());
            right.setRtcpReceiver((_, _) -> received.incrementAndGet());
            left.sendRtp(withTailroom(rtp(SSRC, 4, 30), 64));
            left.sendRtcp(withTailroom(senderReport(SSRC), 64));
            assertEquals(2, received.get());
            assertEquals(4, throwing.calls.get());
            // the index the listener saw spent is recorded: other bytes under it would reuse the keystream
            var other = rtp(SSRC, 4, 30);
            other[20] ^= 1;
            var failure = assertThrows(java.io.IOException.class, () -> left.sendRtp(withTailroom(other, 64)));
            assertTrue(failure.getMessage().contains("REPLAY_FAIL"), failure.getMessage());
            assertEquals(2, received.get());
            assertEquals(0, right.statistics().malformedPackets() + right.statistics().authenticationFailures());
        }
    }

    @Nested
    @DisplayName("seeding the rollover counter")
    class Seeding {
        private final SrtpCryptoSuite suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

        @ParameterizedTest(name = "{0}")
        @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
        @DisplayName("lets a receiver join a stream past its first rollover, as RFC 4771 carries the counter")
        void joinMidStream(SrtpCryptoSuite suite) throws Exception {
            try (var peers = Peers.of(suite)) {
                peers.left().seedSendRollover(SSRC, 7);
                peers.right().seedRollover(SSRC, 7);
                for (var sequence = 100; sequence < 110; sequence++) {
                    peers.left().sendRtp(withTailroom(rtp(SSRC, sequence, 30), 64));
                }
                assertEquals(10, peers.received().get());
                assertEquals((7L << 16) | 109, peers.left().rtpIndex(SSRC, true));
                assertEquals((7L << 16) | 109, peers.right().rtpIndex(SSRC, false));
                assertEquals((7L << 16) | 100, peers.atRight().indexes(false, false).getFirst());
            }
        }

        @Test
        @DisplayName("refuses every packet of a stream whose receiver does not know its counter")
        void unseededReceiver() throws Exception {
            try (var peers = Peers.of(suite)) {
                peers.left().seedSendRollover(SSRC, 7);
                for (var sequence = 0; sequence < 5; sequence++) {
                    peers.left().sendRtp(withTailroom(rtp(SSRC, sequence, 30), 64));
                }
                assertEquals(0, peers.received().get());
                assertEquals(5, peers.right().statistics().authenticationFailures());
            }
        }

        @Test
        @DisplayName("replaces a seed given again before the first packet")
        void reseeded() throws Exception {
            try (var peers = Peers.of(suite)) {
                peers.left().seedSendRollover(SSRC, 2);
                peers.right().seedRollover(SSRC, 9);
                peers.right().seedRollover(SSRC, 2);
                peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 30), 64));
                assertEquals(1, peers.received().get());
            }
        }

        @Test
        @DisplayName("seeds a source keyed per source before its key is resolved")
        void perSource() throws Exception {
            var local = key(suite, 100);
            var senderKey = key(suite, 1);
            var receiverWire = new SyncWire();
            var senderWire = new SyncWire();
            senderWire.peer = receiverWire;
            try (var receiver = SrtpTransport.keyed(receiverWire,
                    SrtpKeying.perSource(local, Map.of(SSRC, senderKey)::get), SrtpOptions.DEFAULT);
                 var sender = SrtpTransport.keyed(senderWire, SrtpKeying.directional(senderKey, local),
                         SrtpOptions.DEFAULT)) {
                var received = new AtomicLong();
                receiver.setRtpReceiver((_, _) -> received.incrementAndGet());
                receiver.seedRollover(SSRC, 3);
                sender.seedSendRollover(SSRC, 3);
                sender.sendRtp(withTailroom(rtp(SSRC, 40, 30), 64));
                assertEquals(1, received.get());
                assertEquals((3L << 16) | 40, receiver.rtpIndex(SSRC, false));
            }
        }

        @Test
        @DisplayName("refuses a seed after the first packet, out of range, or on a closed transport")
        void refused() throws Exception {
            try (var peers = Peers.of(suite)) {
                peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 30), 64));
                assertThrows(IllegalStateException.class, () -> peers.left().seedSendRollover(SSRC, 1));
                assertThrows(IllegalStateException.class, () -> peers.right().seedRollover(SSRC, 1));
                assertThrows(IllegalArgumentException.class, () -> peers.left().seedSendRollover(SSRC + 1, -1));
                assertThrows(IllegalArgumentException.class,
                        () -> peers.left().seedSendRollover(SSRC + 1, 1L << 32));
                assertThrows(IllegalArgumentException.class, () -> peers.right().seedRollover(-1, 0));
                peers.right().close();
                assertThrows(IllegalStateException.class, () -> peers.right().seedRollover(SSRC + 1, 0));
            }
        }
    }

    @Test
    @DisplayName("delivers the reference stream's packets once the reference library authenticates them too")
    void referenceRoundTrip() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        try (var reference = new SrtpTransformer(key(suite, 1).key(), key(suite, 1).salt(), suite)) {
            var wire = new SyncWire();
            var recorder = new Recorder();
            try (var receiver = SrtpTransport.keyed(wire, SrtpKeying.directional(key(suite, 2), key(suite, 1)),
                    SrtpOptions.DEFAULT.withIndexListener(recorder))) {
                receiver.seedRollover(SSRC, 1);
                reference.seedRollover(SSRC, 1);
                var buffer = withTailroom(rtp(SSRC, 5, 30), 64);
                assertEquals(SrtpErrorStatus.OK, reference.protectRtp(new SrtpPacket(buffer)));
                wire.deliver(SrtpTransportTest.bytes(buffer));
                assertEquals(List.of((1L << 16) | 5), recorder.indexes(false, false));
            }
        }
    }
}
