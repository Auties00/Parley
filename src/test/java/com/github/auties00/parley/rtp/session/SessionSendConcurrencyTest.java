package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.RtcpFormatException;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.patterned;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the send path of a session shared by several sending threads: the transport send of one stream's packet
/// must not hold the session's send lock, so another stream's packet can be sent meanwhile, while a BYE still
/// follows every packet already past that lock. The transport blocks the first stream's send until the test lets
/// it go.
@DisplayName("session send concurrency")
class SessionSendConcurrencyTest {
    private static final long FIRST_SSRC = 1111;
    private static final long SECOND_SSRC = 3333;

    /// A transport that records what it sends, in order, and holds the sends of [#FIRST_SSRC] on a latch.
    private static final class GatedTransport implements SessionTransport {
        final CountDownLatch firstEntered = new CountDownLatch(1);
        final CountDownLatch secondSent = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        final List<String> log = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void sendRtp(ByteBuffer plainRtp) throws IOException {
            RtpPacket packet;
            try {
                packet = RtpPacket.parse(plainRtp.duplicate());
            } catch (RtpFormatException exception) {
                throw new AssertionError(exception);
            }
            if (packet.ssrc() == FIRST_SSRC) {
                firstEntered.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
            log.add("rtp " + packet.ssrc());
            if (packet.ssrc() == SECOND_SSRC) {
                secondSent.countDown();
            }
        }

        @Override
        public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
            List<RtcpPacket> packets;
            try {
                packets = RtcpPacket.parseCompound(plainCompoundRtcp.duplicate());
            } catch (RtcpFormatException exception) {
                throw new AssertionError(exception);
            }
            for (var packet : packets) {
                if (packet instanceof Bye bye) {
                    log.add("bye " + bye.ssrcs());
                }
            }
        }

        @Override
        public void setRtpReceiver(PacketReceiver receiver) {
        }

        @Override
        public void setRtcpReceiver(PacketReceiver receiver) {
        }

        @Override
        public int protectionOverhead() {
            return TestNetwork.OVERHEAD;
        }
    }

    private static RtpSession session(GatedTransport transport) {
        // seed: only the session's own SSRC and sequence draws, which the assertions do not depend on
        return RtpSession.builder(transport).manualTimers().random(new SplittableRandom(10)).localSsrc(10)
                .cname("left").extensions(RtpSessionTest.EXTENSIONS).build();
    }

    private static RtpSendStream stream(RtpSession session, String mid, long ssrc) {
        return session.createSendStream(SendStreamConfig.builder(mid, ssrc, 96, 90_000)
                .extensions(RtpSessionTest.EXTENSIONS).build());
    }

    private static Thread sendOne(RtpSendStream stream, AtomicReference<Throwable> failure) {
        return Thread.ofVirtual().start(() -> {
            try {
                stream.send(List.of(new PacketizedPayload(patterned(1, 200), true, Map.of())), 3000,
                        OutgoingPacketScheduler.Priority.VIDEO);
            } catch (IOException | RuntimeException exception) {
                failure.compareAndSet(null, exception);
            }
        });
    }

    @Test
    @Timeout(30)
    @DisplayName("sends another stream's packet while the transport send of the first stream's packet is blocked")
    void sendOutsideSendLock() throws Exception {
        var transport = new GatedTransport();
        var session = session(transport);
        var first = stream(session, "a", FIRST_SSRC);
        var second = stream(session, "b", SECOND_SSRC);
        var failure = new AtomicReference<Throwable>();
        var firstSender = sendOne(first, failure);
        assertTrue(transport.firstEntered.await(10, TimeUnit.SECONDS), "the first send never reached the transport");
        var secondSender = sendOne(second, failure);
        var overlapped = transport.secondSent.await(3, TimeUnit.SECONDS);
        transport.release.countDown();
        firstSender.join();
        secondSender.join();
        assertTrue(overlapped, "the second stream's send waited for the first stream's transport send");
        assertEquals(null, failure.get());
        assertEquals(List.of("rtp " + SECOND_SSRC, "rtp " + FIRST_SSRC), transport.log);
        session.close();
    }

    @Test
    @Timeout(30)
    @DisplayName("sends a removed stream's BYE only after its packet already past the send lock has left")
    void byeFollowsSendInFlight() throws Exception {
        var transport = new GatedTransport();
        var session = session(transport);
        var first = stream(session, "a", FIRST_SSRC);
        var failure = new AtomicReference<Throwable>();
        var sender = sendOne(first, failure);
        assertTrue(transport.firstEntered.await(10, TimeUnit.SECONDS), "the send never reached the transport");
        var remover = Thread.ofVirtual().start(() -> {
            try {
                session.removeSendStream(first);
            } catch (IOException | RuntimeException exception) {
                failure.compareAndSet(null, exception);
            }
        });
        remover.join(500);
        assertTrue(remover.isAlive(), "the BYE did not wait for the send in flight");
        assertFalse(transport.log.stream().anyMatch(entry -> entry.startsWith("bye")), "BYE sent before the packet");
        transport.release.countDown();
        sender.join();
        remover.join();
        assertEquals(null, failure.get());
        assertEquals(2, transport.log.size(), transport.log.toString());
        assertEquals("rtp " + FIRST_SSRC, transport.log.get(0));
        assertTrue(transport.log.get(1).startsWith("bye"), transport.log.toString());
        session.close();
    }
}
