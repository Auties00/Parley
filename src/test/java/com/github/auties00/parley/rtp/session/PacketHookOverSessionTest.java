package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpPacketHook;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// Covers an [RtpSession] sending over an [SrtpTransport] whose [SrtpPacketHook] appends an 8-byte trailer: the
/// session leaves the hook's tailroom after every packet through the transport's protection overhead, every packet
/// and a NACK resend carry the trailer, and the receiving transport strips it before the receiver.
@DisplayName("RtpSession over an SRTP packet hook")
class PacketHookOverSessionTest {
    /// The high half of every trailer.
    private static final int MAGIC = 0x484F4F4B;

    /// A hook whose trailer is `MAGIC` and the protected length, so a resend repeats its datagram.
    static final class LengthTrailer implements SrtpPacketHook {
        final AtomicInteger stripped = new AtomicInteger();
        final AtomicInteger refused = new AtomicInteger();

        @Override
        public int extraTailroom() {
            return 8;
        }

        @Override
        public int afterProtect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            buffer.putLong(offset + length, (long) MAGIC << 32 | length);
            return length + 8;
        }

        @Override
        public int beforeUnprotect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
            var trailer = length >= 8 ? buffer.getLong(offset + length - 8) : 0;
            if ((int) (trailer >>> 32) != MAGIC || (int) trailer != length - 8) {
                refused.incrementAndGet();
                return -1;
            }
            stripped.incrementAndGet();
            return length - 8;
        }
    }

    private static SrtpMasterKey key(SrtpCryptoSuite suite, long seed) {
        // seed: the key material is irrelevant, only that both sides derive the same
        var random = new Random(seed);
        var key = new byte[suite.masterKeyLength()];
        var salt = new byte[suite.masterSaltLength()];
        random.nextBytes(key);
        random.nextBytes(salt);
        return SrtpMasterKey.of(suite, key, salt);
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = SrtpCryptoSuite.class, names = {"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    @DisplayName("carries the trailer on every packet the session sends and resends, and strips it on receive")
    void session(SrtpCryptoSuite suite) throws Exception {
        var leftHook = new LengthTrailer();
        var rightHook = new LengthTrailer();
        try (var link = new MemoryLink()) {
            var left = SrtpTransport.keyed(link.left, SrtpKeying.directional(key(suite, 1), key(suite, 2)),
                    SrtpOptions.DEFAULT.withPacketHook(leftHook));
            var right = SrtpTransport.keyed(link.right, SrtpKeying.directional(key(suite, 2), key(suite, 1)),
                    SrtpOptions.DEFAULT.withPacketHook(rightHook));
            var received = new LinkedBlockingQueue<byte[]>();
            right.setRtpReceiver((packet, _) -> {
                var bytes = new byte[packet.remaining()];
                packet.get(bytes);
                received.add(bytes);
            });
            var sends = new AtomicInteger();
            link.left.dropFilter = _ -> sends.incrementAndGet() == 2;
            var session = RtpSession.builder(left).manualTimers().localSsrc(10).cname("left").extensions(EXTENSIONS)
                    .build();
            try {
                assertEquals(left.protectionOverhead(), session.tailroom());
                var stream = session.createSendStream(video().feedback(Set.of(FeedbackMechanism.NACK)).build());
                var frames = 5;
                for (var frame = 0; frame < frames; frame++) {
                    send(stream, List.of(payload(frame)), 3000L * frame, true, Map.of(),
                            OutgoingPacketScheduler.Priority.VIDEO);
                }
                var first = received.poll(5, TimeUnit.SECONDS);
                assertNotNull(first);
                for (var frame = 2; frame < frames; frame++) {
                    assertNotNull(received.poll(5, TimeUnit.SECONDS), "frame " + frame);
                }
                var lost = ((first[2] & 0xFF) << 8 | (first[3] & 0xFF)) + 1 & 0xFFFF;
                right.sendRtcp(RtcpPacket.encodeCompound(List.of(new Nack(20, VIDEO_SSRC, List.of(lost))),
                        right.protectionOverhead()));
                var resent = received.poll(5, TimeUnit.SECONDS);
                assertNotNull(resent, "the NACKed packet is resent");
                assertEquals(lost, (resent[2] & 0xFF) << 8 | (resent[3] & 0xFF));
                var wire = link.left.sent;
                assertEquals(frames + 1, wire.size());
                assertArrayEquals(wire.get(1), wire.get(frames), "the resend repeats the datagram, trailer included");
                for (var datagram : wire) {
                    assertEquals(MAGIC, ByteBuffer.wrap(datagram).getInt(datagram.length - 8));
                }
                assertEquals(frames, rightHook.stripped.get());
                assertEquals(0, rightHook.refused.get());
                assertEquals(1, leftHook.stripped.get(), "the NACK arrived with its trailer");
                assertEquals(0, right.statistics().malformedPackets());
                assertEquals(0, right.statistics().authenticationFailures());
            } finally {
                session.close();
                left.close();
                right.close();
            }
        }
    }
}
