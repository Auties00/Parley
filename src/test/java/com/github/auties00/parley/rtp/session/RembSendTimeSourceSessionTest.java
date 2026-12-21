package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.cc.CustomSendTimeSource;
import com.github.auties00.parley.cc.RembGenerator;
import com.github.auties00.parley.cc.SendTimeSource;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.SplittableRandom;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs a receive-side estimator through an RTP session whose sender writes no `abs-send-time`: the generator reads
/// the RTP timestamp of a 90 kHz video stream that crosses a simulated bottleneck, through the session's arrival
/// observer, and either only tells the application its estimate or also sends REMB.
///
/// The sender sends 30 frames a second of four 1,000-byte packets, about 1 Mbit/s; every clock is a manual one.
@Timeout(60)
@DisplayName("REMB generator on the RTP timestamp through an RTP session")
class RembSendTimeSourceSessionTest {
    private static final long VIDEO_SSRC = 0xF1DE0;
    private static final long RECEIVER_SSRC = 0x2EC1;
    private static final long AUDIO_SSRC = 0xA0D10;
    private static final long REPAIR_SSRC = 0xFEC0;

    /// The estimates and the REMB messages one run produced.
    private record Run(List<Long> estimates, List<RtcpPacket> rembs, long sentPackets) {
    }

    /// Streams `seconds` of video over a path of `capacityBps` into a generator reading `source`.
    private static Run run(long capacityBps, SendTimeSource source, boolean emitRemb, int seconds) throws Exception {
        var path = new SimulatedPath(capacityBps);
        var estimates = new CopyOnWriteArrayList<Long>();
        var rembs = new CopyOnWriteArrayList<RtcpPacket>();
        var generator = RembGenerator.create(RECEIVER_SSRC, path.clock, rembs::add, source, estimates::add,
                emitRemb);
        // No extension at all: the packets carry no absolute send time
        var sender = RtpSession.builder(path.sender).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(1)).localSsrc(0x5E11).cname("sender").build();
        var receiver = RtpSession.builder(path.receiver).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(2)).localSsrc(RECEIVER_SSRC).cname("receiver")
                .arrivalObserver(generator.arrivalObserver()).build();
        try {
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000).build());
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000).build());
            var frame = new ArrayList<PacketizedPayload>();
            for (var packet = 0; packet < 4; packet++) {
                frame.add(new PacketizedPayload(ByteBuffer.wrap(new byte[1_000]), packet == 3, Map.of()));
            }
            var timestamp = 0L;
            for (var index = 0; index < seconds * 30; index++) {
                stream.send(frame, timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.VIDEO);
                timestamp += 3_000;
                // 33 or 34 ms, so the frames keep 30 a second on the millisecond clock
                path.advance(index % 3 == 2 ? 34 : 33);
                generator.process();
            }
            return new Run(List.copyOf(estimates), List.copyOf(rembs), path.sender.sentRtp);
        } finally {
            sender.close();
            receiver.close();
            generator.close();
        }
    }

    @Test
    @DisplayName("estimates from the RTP timestamp, below the bottleneck, and sends no REMB when told not to")
    void bottleneckWithoutRemb() throws Exception {
        var run = run(600_000, SendTimeSource.rtpTimestamp(96, 90_000), false, 10);
        assertEquals(1_200, run.sentPackets());
        assertFalse(run.estimates().isEmpty(), "the listener heard an estimate");
        assertTrue(run.rembs().isEmpty(), "no REMB left the generator: " + run.rembs());
        var lowest = run.estimates().stream().mapToLong(Long::longValue).min().orElseThrow();
        assertTrue(lowest < 600_000 * 0.9, "the delay trend pulled the estimate under the bottleneck: "
                + run.estimates());
        for (var index = 1; index < run.estimates().size(); index++) {
            assertTrue(!run.estimates().get(index).equals(run.estimates().get(index - 1)),
                    "the listener hears only changes");
        }
    }

    @Test
    @DisplayName("never lowers the estimate on a path with room to spare")
    void headroom() throws Exception {
        var run = run(20_000_000, SendTimeSource.rtpTimestamp(96, 90_000), false, 10);
        assertFalse(run.estimates().isEmpty());
        var first = run.estimates().getFirst();
        assertTrue(run.estimates().stream().allMatch(estimate -> estimate >= first),
                "the estimate only rose: " + run.estimates());
    }

    @Test
    @DisplayName("sends REMB built from the RTP timestamp when asked to, matching the estimates the listener heard")
    void bottleneckWithRemb() throws Exception {
        var run = run(600_000, SendTimeSource.rtpTimestamp(96, 90_000), true, 10);
        assertFalse(run.rembs().isEmpty());
        for (var packet : run.rembs()) {
            var remb = assertInstanceOf(Remb.class, packet);
            assertEquals(List.of(VIDEO_SSRC), remb.ssrcs());
            assertTrue(run.estimates().contains(remb.bitrateBps()), "a REMB carries an estimate the listener heard");
        }
        var lastRemb = (Remb) run.rembs().getLast();
        assertTrue(lastRemb.bitrateBps() < 600_000, "the last REMB is under the bottleneck: " + lastRemb);
    }

    @Test
    @DisplayName("reads only the payload types it has a clock for, so bundled audio and FEC do not read as over-use")
    void bundledAudioAndRepair() throws Exception {
        var path = new SimulatedPath(20_000_000);
        var estimates = new CopyOnWriteArrayList<Long>();
        var generator = RembGenerator.create(RECEIVER_SSRC, path.clock, _ -> {
        }, SendTimeSource.rtpTimestamp(96, 90_000), estimates::add, false);
        var sender = RtpSession.builder(path.sender).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(1)).localSsrc(0x5E11).cname("sender").build();
        var receiver = RtpSession.builder(path.receiver).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(2)).localSsrc(RECEIVER_SSRC).cname("receiver")
                .arrivalObserver(generator.arrivalObserver()).build();
        try {
            var video = sender.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                    .fec(new FecConfig.Custom(120, REPAIR_SSRC, 100, new XorParityScheme())).build());
            var audio = sender.createSendStream(SendStreamConfig.bySsrc(AUDIO_SSRC, 111, 48_000).build());
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                    .fec(new FecConfig.Custom(120, REPAIR_SSRC, 0, new XorParityScheme())).build());
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(AUDIO_SSRC, 111, 48_000).build());
            var frame = new ArrayList<PacketizedPayload>();
            for (var packet = 0; packet < 4; packet++) {
                frame.add(new PacketizedPayload(ByteBuffer.wrap(new byte[1_000]), packet == 3, Map.of()));
            }
            var videoFrames = 0;
            var audioFrames = 0;
            // 10 s: a 30 fps video frame every 33 or 34 ms, a 20 ms audio frame every 20 ms
            for (var millis = 0; millis < 10_000; millis++) {
                if (millis >= videoFrames * 1_000 / 30) {
                    video.send(frame, videoFrames * 3_000L, OutgoingPacketScheduler.Priority.VIDEO);
                    videoFrames++;
                }
                if (millis % 20 == 0) {
                    audio.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[120]), true)),
                            audioFrames * 960L, OutgoingPacketScheduler.Priority.AUDIO);
                    audioFrames++;
                }
                path.advance(1);
                generator.process();
            }
            assertEquals(500, audio.statistics().packetsSent());
            assertEquals(300, video.statistics().fecPacketsSent());
            assertFalse(estimates.isEmpty());
            var first = estimates.getFirst();
            assertTrue(estimates.stream().allMatch(estimate -> estimate >= first),
                    "the estimate only rose: " + estimates);
            assertTrue(estimates.getLast() > 1_500_000, "the estimate grew past the incoming rate: " + estimates);
        } finally {
            sender.close();
            receiver.close();
            generator.close();
        }
    }

    /// The departure time in microseconds the senders write as each packet leaves, in a 32-bit element of its own.
    static class SendMicros implements SendTimeStamper, CustomSendTimeSource {
        static final URI SEND_MICROS = URI.create("urn:example:params:rtp-hdrext:send-micros");
        final boolean perSource;
        int read;

        SendMicros(boolean perSource) {
            this.perSource = perSource;
        }

        @Override
        public int reservedLength(boolean frameStart, boolean keyFrame) {
            return 4;
        }

        @Override
        public void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
                          boolean retransmission) {
            packet.putInt(offset, (int) (sendNanos / 1_000));
        }

        @Override
        public URI extensionUri() {
            return SEND_MICROS;
        }

        @Override
        public int bits() {
            return 32;
        }

        @Override
        public long ticksPerSecond() {
            return 1_000_000;
        }

        @Override
        public long sendTime(ByteBuffer packet, int offset, int length) {
            read++;
            return length == 4 ? packet.getInt(offset) & 0xFFFF_FFFFL : ABSENT;
        }

        @Override
        public boolean clockPerSource() {
            return perSource;
        }
    }

    @ParameterizedTest(name = "a clock per source: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("estimates from a send time element of the application's own, which the senders stamp at egress")
    void customSource(boolean perSource) throws Exception {
        var path = new SimulatedPath(600_000);
        var estimates = new CopyOnWriteArrayList<Long>();
        var source = new SendMicros(perSource);
        var generator = RembGenerator.create(RECEIVER_SSRC, path.clock, _ -> {
        }, source, estimates::add, false);
        var extensions = HeaderExtensionMap.of(Map.of(7, SendMicros.SEND_MICROS))
                .withStampedUri(SendMicros.SEND_MICROS);
        var sender = RtpSession.builder(path.sender).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(1)).localSsrc(0x5E11).cname("sender").build();
        var receiver = RtpSession.builder(path.receiver).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(2)).localSsrc(RECEIVER_SSRC).cname("receiver").extensions(extensions)
                .arrivalObserver(generator.arrivalObserver()).build();
        try {
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                    .extensions(extensions).stamper(new SendMicros(perSource)).build());
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                    .extensions(extensions).build());
            var frame = new ArrayList<PacketizedPayload>();
            for (var packet = 0; packet < 4; packet++) {
                frame.add(new PacketizedPayload(ByteBuffer.wrap(new byte[1_000]), packet == 3, Map.of()));
            }
            for (var index = 0; index < 300; index++) {
                stream.send(frame, index * 3_000L, OutgoingPacketScheduler.Priority.VIDEO);
                path.advance(index % 3 == 2 ? 34 : 33);
            }
            // The queue the bottleneck built drains
            path.advance(10_000);
            assertEquals(1_200, source.read, "the source read every packet's element");
            assertFalse(estimates.isEmpty());
            var lowest = estimates.stream().mapToLong(Long::longValue).min().orElseThrow();
            assertTrue(lowest < 600_000 * 0.9, "the delay trend pulled the estimate under the bottleneck: "
                    + estimates);
        } finally {
            sender.close();
            receiver.close();
            generator.close();
        }
    }

    @Test
    @DisplayName("refuses a custom source without an extension, or whose width or tick rate is out of range")
    void customSourceRanges() {
        var clock = new SimulatedPath(1).clock;
        assertThrows(IllegalArgumentException.class, () -> RembGenerator.create(RECEIVER_SSRC, clock, _ -> {
        }, new SendMicros(false) {
            @Override
            public URI extensionUri() {
                return null;
            }
        }, _ -> {
        }, false));
        assertThrows(IllegalArgumentException.class, () -> RembGenerator.create(RECEIVER_SSRC, clock, _ -> {
        }, new SendMicros(false) {
            @Override
            public int bits() {
                return 63;
            }
        }, _ -> {
        }, false));
        assertThrows(IllegalArgumentException.class, () -> RembGenerator.create(RECEIVER_SSRC, clock, _ -> {
        }, new SendMicros(false) {
            @Override
            public long ticksPerSecond() {
                return (1L << 32) + 1;
            }
        }, _ -> {
        }, false));
    }

    @Test
    @DisplayName("reads a custom source's extension once, when the generator is created, and refuses arrival records")
    void customSourceReadOnce() {
        var path = new SimulatedPath(600_000);
        var reads = new int[1];
        var generator = RembGenerator.create(RECEIVER_SSRC, path.clock, _ -> {
        }, new SendMicros(false) {
            @Override
            public URI extensionUri() {
                // A source that names another element after the first read must not move the session to it
                return reads[0]++ == 0 ? SEND_MICROS : URI.create("urn:example:params:rtp-hdrext:other");
            }
        }, _ -> {
        }, false);
        var receiver = RtpSession.builder(path.receiver).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(2)).localSsrc(RECEIVER_SSRC).cname("receiver")
                .arrivalObserver(generator.arrivalObserver()).build();
        try {
            assertEquals(1, reads[0], "the extension was read once");
            var record = new PacketArrival(VIDEO_SSRC, 96, 1, 1_000, OptionalInt.empty(),
                    OptionalInt.empty(), 3_000, 1_000_000_000L);
            assertThrows(IllegalStateException.class, () -> generator.onPacketReceived(record));
            assertThrows(IllegalStateException.class, () -> generator.arrivalObserver().accept(record));
            assertEquals(0, generator.incomingBitrate(), "a refused record counts toward nothing");
        } finally {
            receiver.close();
            generator.close();
        }
    }

    @Test
    @DisplayName("still routes every packet to its stream when the arrival observer throws on each one")
    void failingObserverKeepsMedia() throws Exception {
        var path = new SimulatedPath(20_000_000);
        var generator = RembGenerator.create(RECEIVER_SSRC, path.clock, _ -> {
        }, new SendMicros(false), _ -> {
        }, false);
        var calls = new int[1];
        var sender = RtpSession.builder(path.sender).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(1)).localSsrc(0x5E11).cname("sender").build();
        // A wrapping observer, so the session hands it records, which a custom-source generator refuses
        var receiver = RtpSession.builder(path.receiver).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(2)).localSsrc(RECEIVER_SSRC).cname("receiver")
                .arrivalObserver(arrival -> {
                    calls[0]++;
                    generator.arrivalObserver().accept(arrival);
                }).build();
        try {
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000).build());
            var incoming = receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000).build());
            var timestamp = 0L;
            for (var index = 0; index < 30; index++) {
                stream.send(List.of(new PacketizedPayload(ByteBuffer.wrap(new byte[500]), true, Map.of())),
                        timestamp, OutgoingPacketScheduler.Priority.VIDEO);
                timestamp += 3_000;
                path.advance(33);
            }
            assertEquals(30, calls[0], "the observer saw every packet");
            assertEquals(30, incoming.statistics().packetsReceived(), "every packet reached its stream");
        } finally {
            sender.close();
            receiver.close();
            generator.close();
        }
    }

    @Test
    @DisplayName("makes no estimate at all on abs-send-time when the sender writes none")
    void absSendTimeMissing() throws Exception {
        var run = run(600_000, SendTimeSource.absSendTime(), true, 3);
        assertTrue(run.estimates().isEmpty());
        assertTrue(run.rembs().isEmpty());
    }

    @Test
    @DisplayName("still estimates on abs-send-time when the sender writes it, through the same observer")
    void absSendTimePresent() throws Exception {
        var path = new SimulatedPath(600_000);
        var estimates = new CopyOnWriteArrayList<Long>();
        var generator = RembGenerator.create(RECEIVER_SSRC, path.clock, _ -> {
        }, SendTimeSource.absSendTime(), estimates::add, false);
        var extensions = HeaderExtensionMap.of(Map.of(5, HeaderExtensionUris.ABS_SEND_TIME));
        var sender = RtpSession.builder(path.sender).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(1)).localSsrc(0x5E11).cname("sender").build();
        var receiver = RtpSession.builder(path.receiver).clock(path.clock).wallClock(path.clock).manualTimers()
                // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                .random(new SplittableRandom(2)).localSsrc(RECEIVER_SSRC).cname("receiver").extensions(extensions)
                .arrivalObserver(generator.arrivalObserver()).build();
        try {
            var stream = sender.createSendStream(SendStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                    .extensions(extensions).build());
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(VIDEO_SSRC, 96, 90_000)
                    .extensions(extensions).build());
            var frame = new ArrayList<PacketizedPayload>();
            for (var packet = 0; packet < 4; packet++) {
                frame.add(new PacketizedPayload(ByteBuffer.wrap(new byte[1_000]), packet == 3, Map.of()));
            }
            for (var index = 0; index < 300; index++) {
                stream.send(frame, index * 3_000L, OutgoingPacketScheduler.Priority.VIDEO);
                path.advance(index % 3 == 2 ? 34 : 33);
            }
            assertFalse(estimates.isEmpty());
            var lowest = estimates.stream().mapToLong(Long::longValue).min().orElseThrow();
            assertTrue(lowest < 600_000 * 0.9, "estimates: " + estimates);
        } finally {
            sender.close();
            receiver.close();
            generator.close();
        }
    }
}
