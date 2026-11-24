package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// Covers a NACK answered without RTX end to end, over two [SrtpTransport]s keyed with SDES on an in-memory link: the
/// resend goes out under the original SRTP index, which every suite must allow for the bytes first sent, and the
/// receiver's replay window must still hold that index when the resend arrives, however many packets followed the
/// lost one.
@DisplayName("NACK without RTX over SRTP")
class NackOverSrtpTest {
    /// How long the sender's socket takes to return from the resend, far longer than the receiver takes to see it.
    private static final long RESEND_RETURN_DELAY_NANOS = TimeUnit.MILLISECONDS.toNanos(30);

    @ParameterizedTest(name = "{0}, cryptex {1}, {2} frames")
    @CsvSource({"AEAD_AES_128_GCM, false, 3", "AEAD_AES_256_GCM, false, 3", "AEAD_AES_128_GCM, true, 3",
            "AES_CM_128_HMAC_SHA1_80, false, 3", "AES_CM_128_HMAC_SHA1_80, true, 3",
            "AEAD_AES_128_GCM, false, 100", "AEAD_AES_256_GCM, false, 100", "AEAD_AES_128_GCM, true, 100",
            "AES_CM_128_HMAC_SHA1_80, false, 100", "AES_CM_128_HMAC_SHA1_80, true, 100",
            "AEAD_AES_128_GCM, false, 1000", "AES_CM_128_HMAC_SHA1_80, true, 1000"})
    @DisplayName("resends the lost packet under its original index, the same datagram as the first time, and the "
            + "receiver accepts it up to a thousand packets late")
    void resendWithoutRtx(SrtpCryptoSuite suite, boolean cryptex, int frames) throws Exception {
        var options = SrtpOptions.DEFAULT.withCryptex(cryptex);
        // seed: the key material is irrelevant
        var random = new Random(7);
        var leftKey = new byte[suite.masterKeyLength() + suite.masterSaltLength()];
        var rightKey = new byte[leftKey.length];
        random.nextBytes(leftKey);
        random.nextBytes(rightKey);
        var leftCrypto = new SdesCrypto(1, suite, leftKey);
        var rightCrypto = new SdesCrypto(1, suite, rightKey);
        try (var link = new MemoryLink()) {
            var sends = new AtomicInteger();
            // The resend returns from the socket late, so the receiver has it well before the sender counts it: the
            // session counts a packet after its send, on the thread that handled the NACK
            var slowResend = new DatagramTransport() {
                @Override
                public void send(ByteBuffer datagram) throws IOException {
                    link.left.send(datagram);
                    if (sends.get() > frames) {
                        LockSupport.parkNanos(RESEND_RETURN_DELAY_NANOS);
                    }
                }

                @Override
                public void setReceiver(PacketReceiver receiver) {
                    link.left.setReceiver(receiver);
                }

                @Override
                public int maxDatagramSize() {
                    return link.left.maxDatagramSize();
                }

                @Override
                public void close() {
                    link.left.close();
                }
            };
            var left = SrtpTransport.sdes(slowResend, leftCrypto, rightCrypto, options);
            var right = SrtpTransport.sdes(link.right, rightCrypto, leftCrypto, options);
            var received = new LinkedBlockingQueue<byte[]>();
            right.setRtpReceiver((packet, _) -> {
                var bytes = new byte[packet.remaining()];
                packet.get(bytes);
                received.add(bytes);
            });
            link.left.dropFilter = _ -> sends.incrementAndGet() == 2;
            var session = RtpSession.builder(left).manualTimers().localSsrc(10).cname("left").extensions(EXTENSIONS)
                    .build();
            try {
                var stream = session.createSendStream(video().feedback(Set.of(FeedbackMechanism.NACK)).build());
                for (var frame = 0; frame < frames; frame++) {
                    send(stream, List.of(payload(frame)), 3000L * frame, true, Map.of(), OutgoingPacketScheduler
                            .Priority.VIDEO);
                }
                var first = received.poll(5, TimeUnit.SECONDS);
                assertNotNull(first);
                // every frame but the lost second one arrives before the NACK
                for (var frame = 2; frame < frames; frame++) {
                    assertNotNull(received.poll(5, TimeUnit.SECONDS), "frame " + frame);
                }
                var lost = ((first[2] & 0xFF) << 8 | (first[3] & 0xFF)) + 1 & 0xFFFF;
                var nack = RtcpPacket.encodeCompound(List.of(new Nack(20, VIDEO_SSRC, List.of(lost))),
                        right.protectionOverhead());
                right.sendRtcp(nack);
                var resent = received.poll(5, TimeUnit.SECONDS);
                assertNotNull(resent, "the NACKed packet is resent");
                assertEquals(lost, (resent[2] & 0xFF) << 8 | (resent[3] & 0xFF));
                var wire = link.left.sent;
                assertEquals(frames + 1, wire.size());
                assertArrayEquals(wire.get(1), wire.get(frames), "the resend repeats the datagram that was lost");
                assertEquals(0, right.statistics().replayedPackets());
                assertEquals(0, left.statistics().replayedPackets());
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (stream.statistics().retransmittedPacketsSent() == 0 && System.nanoTime() < deadline) {
                    Thread.sleep(1);
                }
                assertEquals(1, stream.statistics().retransmittedPacketsSent());
            } finally {
                session.close();
                left.close();
                right.close();
            }
        }
    }
}
