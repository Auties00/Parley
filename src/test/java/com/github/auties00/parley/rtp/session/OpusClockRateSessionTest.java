package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.OpusRtpProfile;
import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs Opus on RTP clocks of 8, 16 and 48 kHz through two sessions: the sender's reports, the playout buffer's
/// schedule, and the capture times lip sync compares, all at the stream's clock, with the 20 ms packets' durations
/// read from their table-of-contents bytes and scaled by the [OpusRtpProfile].
@DisplayName("Opus on a non-48 kHz RTP clock")
class OpusClockRateSessionTest {
    private static final long SSRC = 77;

    /// A 20 ms CELT fullband packet: configuration 31, one frame.
    private static final byte TOC_20_MS = (byte) 0xF8;

    @ParameterizedTest(name = "{0} Hz, {1} channels")
    @CsvSource({"8000, 1", "16000, 1", "48000, 2"})
    @DisplayName("plays 20 ms apart, reports and dates frames at the stream's clock")
    void clockRate(int clockRate, int channels) throws Exception {
        var profile = OpusRtpProfile.of(clockRate, channels);
        var format = OpusFormat.of(Codec.of("audio/opus", clockRate, channels), profile);
        var step = profile.ticks(960);
        assertEquals(clockRate / 50, step);
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var right = net.session(net.right, 20).build();
        var send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 111, clockRate).build());
        var buffer = AudioPlayoutBuffer.create(format, AudioPlayoutConfig.defaults().withClock(net.clock)
                .withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
        var receive = right.createReceiveStream(ReceiveStreamConfig.builder(111, clockRate).ssrc(SSRC).build());
        receive.setPacketReceiver(packet -> buffer.insert(packet, net.clock.nanos()));
        var packetizer = format.packetizer();
        var sentAt = new HashMap<Long, Instant>();
        var playedAt = new ArrayList<Long>();
        var dated = new ArrayList<EncodedFrame>();
        var missing = 0;
        var clockSet = false;
        var lastSendNanos = 0L;
        for (var index = 0; index < 150; index++) {
            var timestamp = 5_000L + (long) step * index;
            sentAt.put(timestamp, net.clock.instant());
            lastSendNanos = net.clock.nanos();
            var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{TOC_20_MS, (byte) index, 1, 2}),
                    timestamp, true);
            send.send(frame, packetizer, OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
            for (var millis = 0; millis < 20; millis++) {
                net.clock.advanceMillis(1);
                left.tick();
                right.tick();
                net.deliver();
                if (!clockSet && receive.senderClock().isPresent()) {
                    var mapping = receive.senderClock().get();
                    assertEquals(clockRate, mapping.clockRate());
                    buffer.setSenderClock(mapping);
                    clockSet = true;
                }
                var outcome = buffer.poll();
                if (outcome.isPresent()) {
                    switch (outcome.get()) {
                        case AudioPlayout.Frame(var played, var duration) -> {
                            assertEquals(Duration.ofMillis(20), duration);
                            playedAt.add(net.clock.nanos());
                            if (played.captureTime().isPresent()) {
                                dated.add(played);
                            }
                        }
                        case AudioPlayout.Missing ignored -> missing++;
                        case AudioPlayout.Silence ignored -> {
                        }
                    }
                }
            }
        }
        assertTrue(playedAt.size() >= 145, "played " + playedAt.size());
        assertEquals(0, missing, "frames concealed");
        for (var index = 1; index < playedAt.size(); index++) {
            assertEquals(20_000_000L, playedAt.get(index) - playedAt.get(index - 1), "playout spacing");
        }
        assertTrue(clockSet, "no sender report reached the receiver");
        assertTrue(dated.size() > 50, "dated " + dated.size());
        var tick = Duration.ofNanos(1_000_000_000L / clockRate);
        for (var frame : dated) {
            var expected = sentAt.get(frame.rtpTimestamp());
            var error = Duration.between(expected, frame.captureTime().orElseThrow()).abs();
            assertTrue(error.compareTo(tick.multipliedBy(2)) <= 0, "capture time off by " + error);
        }
        assertSenderReportClock(net, left, clockRate, lastSendNanos);
    }

    /// Checks that the next sender report extrapolates the last packet's timestamp, sent at `sentNanos`, at the
    /// stream's clock rate.
    private static void assertSenderReportClock(TestNetwork net, RtpSession session, int clockRate, long sentNanos) {
        var lastSent = net.left.sentRtp.getLast();
        Map.Entry<Long, SenderReport> found = null;
        var before = net.left.sentRtcpOf(SenderReport.class).size();
        for (var step = 0; step < 2_000 && found == null; step++) {
            net.clock.advanceMillis(5);
            session.tick();
            var reports = net.left.sentRtcpOf(SenderReport.class);
            if (reports.size() > before) {
                found = Map.entry(net.clock.nanos(), reports.getLast());
            }
        }
        assertNotNull(found, "no sender report");
        var report = found.getValue();
        var elapsed = Duration.between(net.clock.instant().minusNanos(net.clock.nanos() - sentNanos),
                NtpTime.toInstant(report.ntpTimestamp())).toNanos();
        var expected = (lastSent.timestamp() + elapsed * clockRate / 1_000_000_000L) & 0xFFFFFFFFL;
        assertEquals(expected, report.rtpTimestamp(), Math.max(2, clockRate / 1000),
                "RTP timestamp of a sender report " + elapsed / 1_000_000 + " ms after the last packet");
    }
}
