package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 3550 section 6.4.1 defines the DLSR of a reception report block as the delay between receiving the last SR
/// from the source and sending the block, and the sender measures the round trip from it. A regular report built at
/// the start of a timer tick is sent only after the tick has handed the packets it released to the stream's receiver,
/// so the time the receiver takes is left out of the DLSR, and the peer measures it as network round trip. The
/// manual clock moves 300 ms while the receiver runs; the SR reaches the receiver without delay.
@DisplayName("DLSR of a regular report sent after the tick delivered packets")
class StaleDelaySinceLastReportTest {
    @Test
    @DisplayName("counts the delay up to the moment the report block is sent")
    void delayUntilSent() throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).extensions(EXTENSIONS).build();
        var stream = left.createSendStream(video().build());
        var right = net.session(net.right, 20).extensions(EXTENSIONS).build();
        var heldSequence = new AtomicLong(-1);
        var slept = new AtomicBoolean();
        right.createReceiveStream(videoReceiver().reorderDelay(java.time.Duration.ofMillis(100)).build(), packet -> {
            if (packet.sequence() == heldSequence.get() && !slept.getAndSet(true)) {
                // the receiver, the application's jitter buffer, takes 300 ms with this packet
                net.clock.advanceMillis(300);
            }
        }, sequence -> {
        });

        send(stream, List.of(payload(0)), 0, true, Map.of(), VIDEO);
        net.deliver();
        net.clock.advanceMillis(6_000);
        send(stream, List.of(payload(1)), 3000, true, Map.of(), VIDEO);
        left.tick();
        var srArrival = net.clock.nanos();
        net.deliver();

        // the next packet is lost, so the one after it is held for reordering and released by a tick
        var sequences = new ArrayList<Integer>();
        net.left.dropRtp = packet -> {
            sequences.add(packet.sequence());
            return sequences.size() == 1;
        };
        send(stream, List.of(payload(2)), 6000, true, Map.of(), VIDEO);
        send(stream, List.of(payload(3)), 9000, true, Map.of(), VIDEO);
        heldSequence.set(sequences.get(1));
        net.deliver();

        var reportSentAt = new AtomicLong(-1);
        net.right.beforeRtcp = () -> reportSentAt.set(net.clock.nanos());
        net.right.sentRtcp.clear();
        net.clock.advanceMillis(6_000);
        right.tick();
        assertTrue(slept.get(), "the tick handed the held packet to the receiver");
        var block = net.right.sentRtcpOf(ReceiverReport.class).stream()
                .flatMap(report -> report.reports().stream())
                .filter(report -> report.ssrc() == VIDEO_SSRC && report.lastSenderReport() != 0)
                .reduce((first, second) -> second).orElseThrow();
        var dlsrMillis = NtpTime.compactToNanos(block.delaySinceLastSenderReport()) / 1e6;
        var actualMillis = (reportSentAt.get() - srArrival) / 1e6;

        // the test network holds the report from its send until this delivery, which is its whole transit
        var transitMillis = (net.clock.nanos() - reportSentAt.get()) / 1e6;
        net.deliver();
        var rttMillis = stream.statistics().remote().orElseThrow().roundTripTime().orElseThrow().toNanos() / 1e6;
        assertAll(
                () -> assertEquals(actualMillis, dlsrMillis, 1.0,
                        "the DLSR the block carries, against the time from the SR's arrival to the report's send"),
                () -> assertEquals(transitMillis, rttMillis, 1.0,
                        "the round trip the sender measures, against the time the report spent in the network"));
    }
}
