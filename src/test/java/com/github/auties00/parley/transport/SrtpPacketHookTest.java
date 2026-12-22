package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntUnaryOperator;

import static com.github.auties00.parley.transport.SrtpKeyedTest.key;
import static com.github.auties00.parley.transport.SrtpTransportTest.bytes;
import static com.github.auties00.parley.transport.SrtpTransportTest.rtp;
import static com.github.auties00.parley.transport.SrtpTransportTest.senderReport;
import static com.github.auties00.parley.transport.SrtpTransportTest.withTailroom;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [SrtpPacketHook]: a hook that appends an 8-byte trailer after the tag of every packet and strips it from
/// every received one, end to end, and the hooks that break the contract on either side.
@DisplayName("SrtpTransport packet hook")
class SrtpPacketHookTest {
    private static final long SSRC = 0x7A11L;

    /// The high half of every trailer, so a receiver tells a trailer from tampered bytes.
    private static final int MAGIC = 0x54524C52;

    /// A hook that appends `MAGIC` and a counter after every protected packet, and strips and records them.
    static final class TrailerHook implements SrtpPacketHook {
        final AtomicInteger next = new AtomicInteger();
        final List<Long> sent = new CopyOnWriteArrayList<>();
        final List<Long> received = new CopyOnWriteArrayList<>();
        final List<Integer> receivedOffsets = new CopyOnWriteArrayList<>();

        @Override
        public int extraTailroom() {
            return 8;
        }

        @Override
        public int afterProtect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            var trailer = ((long) MAGIC << 32) | (next.getAndIncrement() << 1) | (rtcp ? 1 : 0);
            buffer.putLong(offset + length, trailer);
            sent.add(trailer);
            return length + 8;
        }

        @Override
        public int beforeUnprotect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            if (length < 8) {
                return -1;
            }
            var trailer = buffer.getLong(offset + length - 8);
            if ((int) (trailer >>> 32) != MAGIC || ((trailer & 1) == 1) != rtcp) {
                return -1;
            }
            received.add(trailer);
            receivedOffsets.add(offset);
            return length - 8;
        }
    }

    /// Two transports over synchronous wires whose options carry the given hooks.
    record Peers(SrtpTransport left, SrtpTransport right, SyncWire leftWire, SyncWire rightWire,
                 List<byte[]> rtpAtRight, List<byte[]> rtcpAtRight) implements AutoCloseable {
        static Peers of(SrtpCryptoSuite suite, SrtpPacketHook leftHook, SrtpPacketHook rightHook) {
            var leftWire = new SyncWire();
            var rightWire = new SyncWire();
            SyncWire.connect(leftWire, rightWire);
            var left = SrtpTransport.keyed(leftWire, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                    SrtpOptions.DEFAULT.withPacketHook(leftHook));
            var right = SrtpTransport.keyed(rightWire, SrtpKeying.directional(key(suite, 2), key(suite, 1)),
                    SrtpOptions.DEFAULT.withPacketHook(rightHook));
            var rtp = new CopyOnWriteArrayList<byte[]>();
            var rtcp = new CopyOnWriteArrayList<byte[]>();
            right.setRtpReceiver((packet, _) -> rtp.add(bytes(packet)));
            right.setRtcpReceiver((packet, _) -> rtcp.add(bytes(packet)));
            return new Peers(left, right, leftWire, rightWire, rtp, rtcp);
        }

        @Override
        public void close() {
            left.close();
            right.close();
        }
    }

    /// {@return the length of `packet` once protected under `suite` without a hook}
    private static int protectedLength(SrtpCryptoSuite suite, byte[] packet, boolean rtcp) throws IOException {
        var wire = new SyncWire();
        wire.hold = true;
        try (var transport = SrtpTransport.keyed(wire, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                SrtpOptions.DEFAULT)) {
            if (rtcp) {
                transport.sendRtcp(withTailroom(packet, 64));
            } else {
                transport.sendRtp(withTailroom(packet, 64));
            }
            return wire.last().length;
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32",
            "AEAD_AES_128_GCM"})
    @DisplayName("carries an 8-byte trailer after the tag of every RTP and RTCP packet, end to end")
    void endToEnd(SrtpCryptoSuite suite) throws Exception {
        var leftHook = new TrailerHook();
        var rightHook = new TrailerHook();
        try (var peers = Peers.of(suite, leftHook, rightHook)) {
            var plain = SrtpTransport.keyed(new SyncWire(), SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                    SrtpOptions.DEFAULT);
            assertEquals(plain.protectionOverhead() + 8, peers.left().protectionOverhead());
            plain.close();
            for (var sequence = 0; sequence < 5; sequence++) {
                var packet = rtp(SSRC, sequence, 100);
                // exactly the tailroom the transport asks for: protected in place, trailer included
                var buffer = withTailroom(packet, peers.left().protectionOverhead());
                peers.left().sendRtp(buffer);
                var wire = peers.leftWire().last();
                assertEquals(protectedLength(suite, packet, false) + 8, wire.length);
                assertEquals(leftHook.sent.get(sequence), ByteBuffer.wrap(wire).getLong(wire.length - 8));
                assertArrayEquals(packet, peers.rtpAtRight().get(sequence));
            }
            peers.left().sendRetainedRtp(ByteBuffer.wrap(rtp(SSRC, 5, 100)).asReadOnlyBuffer());
            peers.left().sendRtcp(withTailroom(senderReport(SSRC), 64));
            var rtcpWire = peers.leftWire().last();
            assertEquals(protectedLength(suite, senderReport(SSRC), true) + 8, rtcpWire.length);
            assertEquals(6, peers.rtpAtRight().size());
            assertEquals(1, peers.rtcpAtRight().size());
            assertArrayEquals(senderReport(SSRC), peers.rtcpAtRight().getFirst());
            assertEquals(leftHook.sent, rightHook.received);
            assertEquals(0, peers.right().statistics().malformedPackets());
            assertEquals(0, peers.right().statistics().authenticationFailures());
        }
    }

    @Test
    @DisplayName("hands the hook absolute indexes and a read-only buffer as the path delivered them")
    void absoluteIndexes() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var leftHook = new TrailerHook();
        var rightHook = new TrailerHook();
        try (var peers = Peers.of(suite, leftHook, rightHook)) {
            peers.leftWire().hold = true;
            peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64));
            peers.left().sendRtp(withTailroom(rtp(SSRC, 2, 40), 64));
            peers.rightWire().deliverAt(peers.leftWire().sent.get(0), 37);
            peers.rightWire().readOnly = true;
            peers.rightWire().deliverAt(peers.leftWire().sent.get(1), 5);
            assertEquals(List.of(37, 5), rightHook.receivedOffsets);
            assertArrayEquals(rtp(SSRC, 1, 40), peers.rtpAtRight().get(0));
            assertArrayEquals(rtp(SSRC, 2, 40), peers.rtpAtRight().get(1));
        }
    }

    @Test
    @DisplayName("leaves the trailer outside SRTP: a receiver without the hook fails to authenticate it")
    void trailerIsNotSrtp() throws Exception {
        try (var peers = Peers.of(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, new TrailerHook(), SrtpPacketHook.NONE)) {
            peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64));
            assertEquals(0, peers.rtpAtRight().size());
            assertEquals(1, peers.right().statistics().authenticationFailures());
        }
    }

    @Test
    @DisplayName("drops a datagram whose trailer the hook refuses as malformed, before unprotecting it")
    void tamperedTrailer() throws Exception {
        var rightHook = new TrailerHook();
        try (var peers = Peers.of(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80, new TrailerHook(), rightHook)) {
            peers.leftWire().hold = true;
            peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64));
            var tampered = peers.leftWire().last().clone();
            tampered[tampered.length - 5] ^= 1;
            tampered[tampered.length - 6] ^= 1;
            peers.rightWire().deliver(tampered);
            assertEquals(1, peers.right().statistics().malformedPackets());
            assertEquals(0, peers.right().statistics().authenticationFailures());
            // the genuine datagram still goes through: the refusal moved no replay window
            peers.rightWire().deliver(peers.leftWire().last());
            assertEquals(1, peers.rtpAtRight().size());
        }
    }

    /// A hook whose send side returns `onSend` of the protected length and whose receive side returns `onReceive`
    /// of the datagram length, with 8 bytes of tailroom.
    private static SrtpPacketHook hook(IntUnaryOperator onSend, IntUnaryOperator onReceive) {
        return new SrtpPacketHook() {
            @Override
            public int extraTailroom() {
                return 8;
            }

            @Override
            public int afterProtect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
                return onSend.applyAsInt(length);
            }

            @Override
            public int beforeUnprotect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
                return onReceive.applyAsInt(length);
            }
        };
    }

    @Nested
    @DisplayName("refuses a hook that")
    class Contract {
        private final SrtpCryptoSuite suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

        @Test
        @DisplayName("appends past its tailroom or shortens the packet, sending nothing")
        void sendLengths() {
            for (var bad : List.<IntUnaryOperator>of(length -> length + 9, length -> length - 1)) {
                try (var peers = Peers.of(suite, hook(bad, length -> length), SrtpPacketHook.NONE)) {
                    assertThrows(IOException.class, () -> peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64)));
                    assertThrows(IOException.class, () -> peers.left().sendRtcp(withTailroom(senderReport(SSRC), 64)));
                    assertTrue(peers.leftWire().sent.isEmpty());
                }
            }
        }

        @Test
        @DisplayName("throws after the protection, failing the send with an IOException and sending nothing")
        void sendThrows() throws Exception {
            var failing = hook(_ -> {
                throw new IllegalStateException("hook failure");
            }, length -> length);
            try (var peers = Peers.of(suite, failing, SrtpPacketHook.NONE)) {
                var rtpFailure = assertThrows(IOException.class,
                        () -> peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64)));
                assertTrue(rtpFailure.getCause() instanceof IllegalStateException, String.valueOf(rtpFailure));
                var rtcpFailure = assertThrows(IOException.class,
                        () -> peers.left().sendRtcp(withTailroom(senderReport(SSRC), 64)));
                assertTrue(rtcpFailure.getCause() instanceof IllegalStateException, String.valueOf(rtcpFailure));
                assertTrue(peers.leftWire().sent.isEmpty());
            }
            // the protection lock is released: a transport whose hook failed once keeps sending
            var calls = new AtomicInteger();
            var once = hook(length -> {
                if (calls.getAndIncrement() == 0) {
                    throw new IllegalStateException("hook failure");
                }
                return length;
            }, length -> length);
            try (var peers = Peers.of(suite, once, SrtpPacketHook.NONE)) {
                assertThrows(IOException.class, () -> peers.left().sendRtcp(withTailroom(senderReport(SSRC), 64)));
                peers.left().sendRtcp(withTailroom(senderReport(SSRC), 64));
                peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64));
                assertEquals(1, peers.rtcpAtRight().size());
                assertEquals(1, peers.rtpAtRight().size());
            }
        }

        @Test
        @DisplayName("returns a length past the datagram or a negative one, or throws, counting it malformed")
        void receiveLengths() throws Exception {
            for (var bad : List.<IntUnaryOperator>of(length -> length + 1, length -> -1, length -> {
                throw new IllegalStateException("hook failure");
            })) {
                try (var peers = Peers.of(suite, SrtpPacketHook.NONE, hook(length -> length, bad))) {
                    peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64));
                    assertEquals(1, peers.right().statistics().malformedPackets());
                    assertEquals(0, peers.rtpAtRight().size());
                }
            }
        }

        @Test
        @DisplayName("consumes a datagram, dropping it without a count")
        void consumed() throws Exception {
            try (var peers = Peers.of(suite, SrtpPacketHook.NONE, hook(length -> length, _ -> 0))) {
                peers.left().sendRtp(withTailroom(rtp(SSRC, 1, 40), 64));
                var statistics = peers.right().statistics();
                assertEquals(0, statistics.malformedPackets() + statistics.authenticationFailures()
                        + statistics.rtpPacketsReceived());
            }
        }

        @Test
        @DisplayName("declares a tailroom out of range")
        void tailroom() {
            for (var tailroom : new int[]{-1, SrtpPacketHook.MAX_EXTRA_TAILROOM + 1}) {
                var hook = new SrtpPacketHook() {
                    @Override
                    public int extraTailroom() {
                        return tailroom;
                    }
                };
                assertThrows(IllegalArgumentException.class, () -> SrtpOptions.DEFAULT.withPacketHook(hook));
            }
        }
    }
}
