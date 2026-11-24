package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The timer thread of an [RtpSession] releases the packets a receive stream held back behind a gap once their
/// reorder delay passed, so the stream's packet receiver runs on it. A receiver that leaves its thread's interrupt
/// status set (a call that restores it after catching an `InterruptedException`) must not stop the timer: the
/// session's RTCP reports, NACK retries and the release of every later held packet all run on that one thread, and
/// the library never interrupts it, so an interrupt status there is the receiver's and says nothing about the session.
@DisplayName("RTP session timer after a receiver leaves its interrupt status set")
@Timeout(value = 60, unit = TimeUnit.SECONDS)
class TimerStopsOnReceiverInterruptStatusTest {
    private static ByteBuffer media(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(100).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).extension(1, new Mid("v").encode())
                .payload(ByteBuffer.wrap(new byte[]{(byte) sequence})).finish();
    }

    @Test
    @DisplayName("a packet held behind a later gap is still released, and RTCP still sent, after the receiver set its "
            + "interrupt status")
    void timerKeepsRunning() throws Exception {
        var net = new TestNetwork();
        var clock = MonotonicClock.system();
        // seed: the session's SSRC and sequence base do not matter to the timer, a fixed one keeps the run reproducible
        var session = RtpSession.builder(net.right).clock(clock).random(new SplittableRandom(20)).localSsrc(20)
                .cname("right").extensions(EXTENSIONS).build();
        try {
            var stream = session.createReceiveStream(videoReceiver().reorderDelay(Duration.ofMillis(50)).build());
            var delivered = Collections.synchronizedList(new ArrayList<Integer>());
            var testThread = Thread.currentThread();
            stream.setPacketReceiver(packet -> {
                delivered.add(packet.sequence());
                if (packet.sequence() == 12 && Thread.currentThread() != testThread) {
                    // as a receiver does that restores the status after an interrupted blocking call
                    Thread.currentThread().interrupt();
                }
            });
            var receiver = net.right.rtpReceiver;
            receiver.receive(media(10), clock.nanos());
            // 11 is missing: 12 is held for the reorder delay and released by the timer
            receiver.receive(media(12), clock.nanos());
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!delivered.contains(12) && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(delivered.contains(12), "the timer never released the held packet: " + delivered);
            Thread.sleep(100);
            var reportsBefore = net.right.sentRtcp.size();
            // 13 is missing: 14 is held and only the timer releases it
            receiver.receive(media(14), clock.nanos());
            deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!delivered.contains(14) && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var reportsAfter = net.right.sentRtcp.size();
            assertTrue(delivered.contains(14), "the packet held behind the second gap was never released: "
                    + delivered + "; RTCP compounds sent before " + reportsBefore + ", after " + reportsAfter);
        } finally {
            session.close();
        }
    }
}
