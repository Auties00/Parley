package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Without reduced-size RTCP, AVPF allows one early feedback packet per regular interval (RFC 4585 3.5.2); feedback
/// generated after it waits for the next regular report. A NACK that waits must not spend retries: the regular report
/// asks for the missing packet once, rather than carrying a copy per retry interval and giving the packet up.
@DisplayName("NACK retries while early feedback is not allowed")
class DeferredNackRetriesTest {
    private static final RtcpConfig FULL = new RtcpConfig(true, false, true, Duration.ofSeconds(1), Duration.ZERO,
            2_000_000);

    private static ByteBuffer packet(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(100).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).extension(1, new Mid("v").encode())
                .payload(ByteBuffer.wrap(new byte[]{1})).finish();
    }

    @Test
    @DisplayName("a retry is spent only on a NACK that goes out")
    void retriesSpentOnlyWhenSent() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(EXTENSIONS).rtcp(FULL).build();
        session.createReceiveStream(videoReceiver().nackPolicy(NackPolicy.DEFAULT.withMaxRetries(3))
                .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
        var receiver = net.right.rtpReceiver;
        for (var sequence = 0; sequence < 5; sequence++) {
            receiver.receive(packet(sequence), net.clock.nanos());
        }
        // A regular report first, so the next early packet is the one of this interval
        net.clock.advanceMillis(3_000);
        session.tick();
        // Sequence 5 is lost: its NACK is the early packet of the interval
        receiver.receive(packet(6), net.clock.nanos());
        // Sequence 8 is lost too: its NACK has to wait for the next regular report
        net.clock.advanceMillis(10);
        receiver.receive(packet(7), net.clock.nanos());
        receiver.receive(packet(9), net.clock.nanos());
        for (var step = 0; step < 40; step++) {
            net.clock.advanceMillis(10);
            session.tick();
        }
        net.clock.advanceMillis(3_000);
        session.tick();
        var datagrams = 0;
        var copies = 0;
        for (var compound : net.right.sentRtcp) {
            var named = 0;
            for (RtcpPacket packet : compound) {
                if (packet instanceof Nack nack && nack.sequences().contains(8)) {
                    named++;
                }
            }
            if (named > 0) {
                datagrams++;
                copies += named;
            }
        }
        var nacked = new ArrayList<List<Integer>>();
        for (var nack : net.right.sentRtcpOf(Nack.class)) {
            nacked.add(nack.sequences());
        }
        assertEquals(datagrams, copies, "the NACKs for sequence 8 went out " + copies + " times in " + datagrams
                + " RTCP packet(s): " + nacked + ", all RTCP: " + net.right.sentRtcp);
    }
}
