package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// [RtpSession#removeSendStream(RtpSendStream)] says the removed stream "sends nothing more" once its BYE is out,
/// and the session drops a packet of a removed stream because "RFC 3550 section 6.6 has a source send nothing after"
/// its BYE. A regular report the timer built before the removal must therefore not leave after the BYE with a sender
/// report for the SSRC that said goodbye.
@DisplayName("sender report after the BYE of its SSRC")
class SenderReportAfterByeTest {
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"removeSendStream", "close"})
    @DisplayName("a regular report built before the stream leaves does not follow its BYE")
    void noSenderReportAfterBye(String leaving) throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        var stream = session.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000).build());
        stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{1, 2, 3}), true)), 0,
                OutgoingPacketScheduler.Priority.VIDEO);
        var timer = new AtomicBoolean(true);
        var inside = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var timerThread = new Thread[1];
        // pauses the timer thread once it hands its regular report to the transport, as a slow SRTCP protection or
        // a preempted thread does
        net.left.beforeRtcp = () -> {
            if (Thread.currentThread() == timerThread[0] && timer.getAndSet(false)) {
                inside.countDown();
                try {
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
        };
        // assigned before it starts, so its first report already finds itself in timerThread
        timerThread[0] = Thread.ofPlatform().unstarted(() -> {
            for (var step = 0; step < 300 && timer.get(); step++) {
                net.clock.advanceMillis(10);
                session.tick();
            }
        });
        timerThread[0].start();
        assertTrue(inside.await(10, TimeUnit.SECONDS), "no regular report was sent");
        // the BYE may wait for the report in flight, so the stream leaves on a thread of its own, and the report is
        // released once that thread is done or blocked
        var leaver = Thread.ofPlatform().start(() -> {
            try {
                if (leaving.equals("close")) {
                    session.close();
                } else {
                    session.removeSendStream(stream);
                }
            } catch (Exception exception) {
                throw new RuntimeException(exception);
            }
        });
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (leaver.isAlive() && leaver.getState() != Thread.State.WAITING && System.nanoTime() < deadline) {
            Thread.onSpinWait();
        }
        release.countDown();
        leaver.join(10_000);
        timerThread[0].join(10_000);
        var byeAt = -1;
        var reportAfterBye = new ArrayList<List<RtcpPacket>>();
        for (var index = 0; index < net.left.sentRtcp.size(); index++) {
            var compound = net.left.sentRtcp.get(index);
            if (compound.stream().anyMatch(packet -> packet instanceof Bye bye && bye.ssrcs().contains(1111L))) {
                byeAt = index;
            } else if (byeAt >= 0 && compound.stream()
                    .anyMatch(packet -> packet instanceof SenderReport report && report.ssrc() == 1111L)) {
                reportAfterBye.add(compound);
            }
        }
        assertTrue(byeAt >= 0, "no BYE for the removed stream: " + net.left.sentRtcp);
        assertTrue(reportAfterBye.isEmpty(), "SSRC 1111 sent a sender report after its BYE: " + reportAfterBye);
    }
}
