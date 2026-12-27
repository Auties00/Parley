package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.stream.LongStream;

import static com.github.auties00.parley.payload.TestPackets.array;
import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers RFC 4733 telephone events: the event block codec, the format's event list and marker, the W3C
/// `insertDTMF` timing of [DtmfToneSequence], and the receiver-side [TelephoneEventDetector].
@DisplayName("telephone events")
class TelephoneEventTest {
    /// {@return the seeds of the DTMF sequence fuzz cases}
    static LongStream sequenceCases() {
        return LongStream.range(0, 200);
    }

    @Nested
    @DisplayName("event block")
    class Block {
        @Test
        @DisplayName("encodes the RFC 4733 layout: event, E bit, volume, 16-bit duration")
        void encodes() {
            var event = new TelephoneEvent(1, true, 10, 1000);
            assertArrayEquals(new byte[]{1, (byte) 0x8A, 0x03, (byte) 0xE8}, array(event.toBuffer()));
            assertArrayEquals(new byte[]{11, 0x3F, (byte) 0xFF, (byte) 0xFF},
                    array(new TelephoneEvent(11, false, 63, 65535).toBuffer()));
        }

        @Test
        @DisplayName("parses one block, ignoring the reserved bit and trailing bytes, and several packed blocks")
        void parses() throws PayloadFormatException {
            assertEquals(new TelephoneEvent(1, true, 10, 1000), TelephoneEvent.parse(bytes(1, 0xCA, 3, 0xE8, 9)));
            assertEquals(List.of(new TelephoneEvent(1, true, 10, 400), new TelephoneEvent(2, false, 10, 160)),
                    TelephoneEvent.parseAll(bytes(1, 0x8A, 1, 0x90, 2, 0x0A, 0, 0xA0)));
            assertThrows(PayloadFormatException.class, () -> TelephoneEvent.parse(bytes(1, 2, 3)));
            assertThrows(PayloadFormatException.class, () -> TelephoneEvent.parseAll(bytes(1, 2, 3, 4, 5)));
            assertThrows(PayloadFormatException.class, () -> TelephoneEvent.parseAll(ByteBuffer.allocate(0)));
        }

        @Test
        @DisplayName("maps DTMF characters to events and back")
        void symbols() {
            var expected = "0123456789*#ABCD";
            for (var i = 0; i < expected.length(); i++) {
                assertEquals(OptionalInt.of(i), TelephoneEvent.eventOf(expected.charAt(i)));
                assertEquals(Optional.of(expected.charAt(i)), new TelephoneEvent(i, false, 0, 0).symbol());
            }
            assertEquals(OptionalInt.of(12), TelephoneEvent.eventOf('a'));
            assertTrue(TelephoneEvent.eventOf('E').isEmpty());
            assertTrue(new TelephoneEvent(TelephoneEvent.FLASH, false, 0, 0).symbol().isEmpty());
        }

        @Test
        @DisplayName("rejects out-of-range fields")
        void rejects() {
            assertThrows(IllegalArgumentException.class, () -> new TelephoneEvent(256, false, 0, 0));
            assertThrows(IllegalArgumentException.class, () -> new TelephoneEvent(0, false, 64, 0));
            assertThrows(IllegalArgumentException.class, () -> new TelephoneEvent(0, false, 0, 65536));
        }
    }

    @Nested
    @DisplayName("format")
    class Format {
        @Test
        @DisplayName("reads the event list, defaulting to 0-15")
        void events() {
            var format = new TelephoneEventFormat(Codec.telephoneEvent(8000).withFormatParameters(Map.of("", "0-16,32")));
            var events = format.events();
            assertTrue(events.get(16));
            assertTrue(events.get(32));
            assertFalse(events.get(17));
            var defaults = new TelephoneEventFormat(Codec.of("audio/telephone-event", 8000)).events();
            assertEquals(16, defaults.cardinality());
            var malformed = new TelephoneEventFormat(Codec.of("audio/telephone-event", 8000)
                    .withFormatParameters(Map.of("", "x-3"))).events();
            assertEquals(16, malformed.cardinality());
        }

        @Test
        @DisplayName("reads an event list stored as a bare parameter name, as the SDP model parses a=fmtp")
        void bareEvents() {
            var events = new TelephoneEventFormat(Codec.telephoneEvent(8000)
                    .withFormatParameters(Map.of("0-11", ""))).events();
            assertEquals(12, events.cardinality());
            assertFalse(events.get(12));
            var parsed = new com.github.auties00.parley.sdp.SdpAttribute.Fmtp(101, "0-11,16").parameterMap();
            var fromSdp = new TelephoneEventFormat(Codec.telephoneEvent(8000).withFormatParameters(parsed)).events();
            assertTrue(fromSdp.get(16));
            assertFalse(fromSdp.get(12));
        }

        @Test
        @DisplayName("sets the marker on each new event and round-trips the payload")
        void packetizes() throws PayloadFormatException {
            var format = new TelephoneEventFormat(Codec.telephoneEvent(8000));
            var packetizer = format.packetizer();
            var block = new TelephoneEvent(5, false, 10, 400).toBuffer();
            assertTrue(packetizer.packetize(EncodedFrame.of(MediaKind.AUDIO, block, 100, true)).getFirst().marker());
            assertFalse(packetizer.packetize(EncodedFrame.of(MediaKind.AUDIO, block, 100, true)).getFirst().marker());
            assertTrue(packetizer.packetize(EncodedFrame.of(MediaKind.AUDIO, block, 900, true)).getFirst().marker());
            assertThrows(IllegalArgumentException.class,
                    () -> packetizer.packetize(EncodedFrame.of(MediaKind.AUDIO, bytes(1, 2), 0, true)));
            var frame = TestPackets.assemble(format.depacketizer(), List.of(packet(101, true, 1, 100, block)));
            assertEquals(new TelephoneEvent(5, false, 10, 400), TelephoneEvent.parse(frame.data()));
            assertFalse(TestPackets.valid(format.depacketizer(), packet(101, true, 1, 100, bytes(1, 2))));
        }
    }

    @Nested
    @DisplayName("DtmfToneSequence")
    class Sequence {
        @Test
        @DisplayName("normalises tones and clamps times as insertDTMF does")
        void normalises() {
            var tones = new DtmfToneSequence("1a#,*", Duration.ofMillis(10), Duration.ofMillis(5));
            assertEquals("1A#,*", tones.tones());
            assertEquals(Duration.ofMillis(40), tones.duration());
            assertEquals(Duration.ofMillis(30), tones.interToneGap());
            var long_ = new DtmfToneSequence("1", Duration.ofSeconds(9), Duration.ofSeconds(9));
            assertEquals(Duration.ofMillis(6000), long_.duration());
            assertEquals(Duration.ofMillis(6000), long_.interToneGap());
            assertEquals(Duration.ofMillis(100), DtmfToneSequence.of("1").duration()); // W3C insertDTMF: 100 ms by default
        }

        @ParameterizedTest
        @ValueSource(strings = {"1E", "12 3", "#!", "p"})
        @DisplayName("rejects characters insertDTMF does not accept")
        void rejects(String tones) {
            assertThrows(IllegalArgumentException.class, () -> DtmfToneSequence.of(tones));
        }

        @Test
        @DisplayName("starts each tone after the previous tone and gap, a comma after two seconds")
        void startTimes() {
            var tones = DtmfToneSequence.of("1,2");
            assertEquals(List.of(Duration.ZERO, Duration.ofMillis(170), Duration.ofMillis(2170)), tones.startTimes());
            assertEquals(Duration.ofMillis(2340), tones.totalDuration());
        }

        @Test
        @DisplayName("sends a 100 ms tone at 8 kHz every 50 ms, then its end three times 50 ms apart")
        void packets() {
            var packets = DtmfToneSequence.of("1").packets(8000);
            assertEquals(5, packets.size());
            assertEquals(new DtmfToneSequence.Packet(Duration.ZERO, '1', 0, true, new TelephoneEvent(1, false, 10, 400)),
                    packets.get(0));
            assertEquals(new DtmfToneSequence.Packet(Duration.ofMillis(50), '1', 0, false,
                    new TelephoneEvent(1, false, 10, 800)), packets.get(1));
            for (var i = 2; i < 5; i++) {
                assertEquals(new DtmfToneSequence.Packet(Duration.ofMillis(100 + 50 * (i - 2)), '1', 0, false,
                        new TelephoneEvent(1, true, 10, 800)), packets.get(i));
            }
        }

        @Test
        @DisplayName("starts the next tone after the end packets of a tone when the gap is shorter than two intervals")
        void nextToneAfterEndPackets() {
            var packets = DtmfToneSequence.of("12").packets(8000);
            var first = packets.stream().filter(packet -> packet.tone() == '1').toList();
            var second = packets.stream().filter(packet -> packet.tone() == '2').toList();
            assertEquals(Duration.ofMillis(200), second.getFirst().sendTime());
            assertEquals(200 * 8, second.getFirst().timestampOffset());
            assertTrue(second.getFirst().marker());
            assertEquals(packets.indexOf(first.getLast()) + 1, packets.indexOf(second.getFirst()),
                    "the packets of the two tones do not interleave");
        }

        @Test
        @DisplayName("closes a 2 s tone's first segment at 48 kHz with the maximum duration, sent three times")
        void segmentFinalPacket() {
            var packets = new DtmfToneSequence("5", Duration.ofMillis(2000), Duration.ofMillis(70)).packets(48000);
            var finals = packets.stream().filter(packet -> packet.event().duration() == 0xFFFF).toList();
            assertEquals(3, finals.size());
            for (var i = 0; i < 3; i++) {
                assertEquals(new DtmfToneSequence.Packet(Duration.ofMillis(1350 + 50 * i), '5', 0, false,
                        new TelephoneEvent(5, false, 10, 0xFFFF)), finals.get(i));
            }
            var next = packets.stream().filter(packet -> packet.timestampOffset() == 65535).toList();
            assertEquals(new DtmfToneSequence.Packet(Duration.ofMillis(1350), '5', 65535, false,
                    new TelephoneEvent(5, false, 10, 67200 - 65535)), next.getFirst());
            assertTrue(packets.indexOf(finals.getFirst()) < packets.indexOf(next.getFirst()),
                    "the segment's final packet precedes the next segment");
        }

        @Test
        @DisplayName("treats an update landing on the end of a segment as its final packet")
        void segmentExactBoundary() {
            // a 65535 Hz clock with a 1 s interval makes every update land on a segment boundary; the last
            // retransmission of the second segment would go out with the end packet, so it is left out
            var packets = new DtmfToneSequence("7", Duration.ofMillis(3000), Duration.ofMillis(70))
                    .packets(65535, Duration.ofSeconds(1), 10);
            var expected = List.of(
                    packet7(0, 0, true, false),
                    packet7(1, 0, false, false),
                    packet7(1, 65535, false, false),
                    packet7(2, 0, false, false),
                    packet7(2, 65535, false, false),
                    packet7(2, 131070, false, false),
                    packet7(3, 131070, false, true),
                    packet7(4, 131070, false, true),
                    packet7(5, 131070, false, true));
            assertEquals(expected, packets);
        }

        /// {@return a packet of tone `7` reporting a full segment}
        private static DtmfToneSequence.Packet packet7(long second, long timestamp, boolean marker, boolean end) {
            return new DtmfToneSequence.Packet(Duration.ofSeconds(second), '7', timestamp, marker,
                    new TelephoneEvent(7, end, 10, 65535));
        }

        @ParameterizedTest
        @MethodSource("com.github.auties00.parley.payload.TelephoneEventTest#sequenceCases")
        @DisplayName("lays out random tones as RFC 4733 asks, and the detector rebuilds their durations")
        void sequenceFuzz(long seed) throws PayloadFormatException {
            var random = FuzzInputs.random(seed);
            var rate = List.of(8000, 16000, 48000).get(random.nextInt(3));
            var interval = Duration.ofMillis(10 + random.nextInt(91));
            var duration = Duration.ofMillis(40 + random.nextInt(5961));
            var gap = Duration.ofMillis(30 + random.nextInt(200));
            var packets = new DtmfToneSequence("1#", duration, gap).packets(rate, interval, 10);
            var toneUnits = (duration.toNanos() * rate + 500_000_000L) / 1_000_000_000L;
            for (var i = 1; i < packets.size(); i++) {
                assertTrue(packets.get(i - 1).sendTime().compareTo(packets.get(i).sendTime()) <= 0, "send order");
            }
            var segments = (toneUnits - 1) / 0xFFFF + 1;
            for (var tone : List.of('1', '#')) {
                var own = packets.stream().filter(packet -> packet.tone() == tone).toList();
                assertEquals(1, own.stream().filter(DtmfToneSequence.Packet::marker).count());
                assertTrue(own.getFirst().marker());
                var base = own.getFirst().timestampOffset();
                for (var segment = 0L; segment < segments; segment++) {
                    var timestamp = base + segment * 0xFFFF;
                    var last = segment == segments - 1;
                    var finals = own.stream()
                            .filter(packet -> packet.timestampOffset() == timestamp)
                            .filter(packet -> last ? packet.event().end() : packet.event().duration() == 0xFFFF)
                            .toList();
                    var toneEnd = own.getFirst().sendTime().plus(duration);
                    var expected = last ? 3 : 1;
                    for (var copy = 1; !last && copy < 3; copy++) {
                        if (finals.getFirst().sendTime().plus(interval.multipliedBy(copy)).compareTo(toneEnd) < 0) {
                            expected++;
                        }
                    }
                    assertEquals(expected, finals.size(), "segment " + segment + " sends its final packets");
                    for (var copy = 1; copy < finals.size(); copy++) {
                        assertEquals(finals.get(copy - 1).sendTime().plus(interval), finals.get(copy).sendTime(),
                                "the final packets are one interval apart");
                    }
                    assertTrue(finals.stream().allMatch(packet -> packet.event().end() == last));
                    if (!last) {
                        var firstOfNext = own.stream()
                                .filter(packet -> packet.timestampOffset() == timestamp + 0xFFFF)
                                .findFirst()
                                .orElseThrow();
                        assertTrue(own.indexOf(finals.getFirst()) < own.indexOf(firstOfNext));
                        assertFalse(firstOfNext.marker());
                    }
                }
                assertTrue(own.stream().allMatch(packet -> packet.event().duration() > 0));
                var ended = own.stream().filter(packet -> packet.event().end()).findFirst().orElseThrow();
                assertTrue(own.subList(own.indexOf(ended), own.size()).stream().allMatch(packet -> packet.event().end()),
                        "nothing but the end packet follows the end of the tone");
            }
            var detector = new TelephoneEventDetector();
            var detected = new java.util.ArrayList<TelephoneEventDetector.DetectedEvent>();
            for (var packet : packets) {
                detected.addAll(detector.accept(packet.toFrame(0)));
            }
            assertEquals(2, detected.size());
            for (var event : detected) {
                assertEquals(toneUnits, event.duration());
                assertTrue(event.ended());
            }
        }

        @Test
        @DisplayName("timestamps the second tone at its start time")
        void secondTone() {
            var packets = DtmfToneSequence.of("12").packets(48000, Duration.ofMillis(20), 5);
            var second = packets.stream().filter(packet -> packet.tone() == '2').toList();
            assertTrue(second.getFirst().marker());
            assertEquals(Duration.ofMillis(170), second.getFirst().sendTime());
            assertEquals(170 * 48, second.getFirst().timestampOffset());
            assertEquals(960, second.getFirst().event().duration());
            assertEquals(4800, second.getLast().event().duration());
            assertTrue(second.getLast().event().end());
            var frame = second.getFirst().toFrame(0xFFFFFFF0L);
            assertEquals((0xFFFFFFF0L + 170 * 48) & 0xFFFFFFFFL, frame.rtpTimestamp());
        }

        @Test
        @DisplayName("splits a tone longer than the duration field into segments")
        void segments() {
            var packets = new DtmfToneSequence("5", Duration.ofMillis(3000), Duration.ofMillis(70))
                    .packets(48000, Duration.ofMillis(50), 10);
            var offsets = packets.stream().map(DtmfToneSequence.Packet::timestampOffset).distinct().toList();
            assertEquals(List.of(0L, 65535L, 131070L), offsets);
            for (var packet : packets) {
                assertTrue(packet.event().duration() <= 65535);
                assertTrue(packet.event().duration() > 0);
            }
            assertEquals(1, packets.stream().filter(DtmfToneSequence.Packet::marker).count());
            var end = packets.getLast();
            assertTrue(end.event().end());
            assertEquals(144000 - 131070, end.event().duration());
        }

        @Test
        @DisplayName("produces nothing for a pause-only sequence and validates its arguments")
        void edges() {
            assertTrue(DtmfToneSequence.of(",,").packets(8000).isEmpty());
            assertThrows(IllegalArgumentException.class, () -> DtmfToneSequence.of("1").packets(0));
            assertThrows(IllegalArgumentException.class,
                    () -> DtmfToneSequence.of("1").packets(8000, Duration.ZERO, 10));
            assertThrows(IllegalArgumentException.class,
                    () -> DtmfToneSequence.of("1").packets(8000, Duration.ofMillis(50), 64));
        }
    }

    @Nested
    @DisplayName("TelephoneEventDetector")
    class Detector {
        @Test
        @DisplayName("reports an event once, at its first end packet")
        void once() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            assertTrue(detector.accept(frame(100, 1, false, 400)).isEmpty());
            assertTrue(detector.accept(frame(100, 1, false, 800)).isEmpty());
            var ended = detector.accept(frame(100, 1, true, 800));
            assertEquals(List.of(new TelephoneEventDetector.DetectedEvent(1, Optional.of('1'), 100, 800, 10, true)),
                    ended);
            assertTrue(detector.accept(frame(100, 1, true, 800)).isEmpty());
            assertTrue(detector.accept(frame(100, 1, true, 800)).isEmpty());
        }

        @Test
        @DisplayName("closes an event whose end was lost when the next one starts, and ignores older ones")
        void lostEnd() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            detector.accept(frame(100, 1, false, 400));
            var result = detector.accept(frame(2000, 2, false, 400));
            assertEquals(1, result.size());
            assertFalse(result.getFirst().ended());
            assertEquals(400, result.getFirst().duration());
            assertTrue(detector.accept(frame(100, 1, true, 800)).isEmpty());
            assertEquals('2', detector.accept(frame(2000, 2, true, 800)).getFirst().symbol().orElseThrow());
        }

        @Test
        @DisplayName("ends an event in progress on expire, and ignores its late end packets")
        void expires() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            assertTrue(detector.expire().isEmpty());
            assertFalse(detector.pending());
            detector.accept(frame(100, 11, false, 400));
            assertTrue(detector.pending());
            assertEquals(OptionalLong.of(100), detector.pendingTimestamp());
            var expired = detector.expire().orElseThrow();
            assertEquals(new TelephoneEventDetector.DetectedEvent(11, Optional.of('#'), 100, 400, 10, false), expired);
            assertFalse(detector.pending());
            assertTrue(detector.expire().isEmpty());
            assertTrue(detector.accept(frame(100, 11, true, 800)).isEmpty(), "a late end copy is not reported again");
            assertEquals('4', detector.accept(frame(2000, 4, true, 800)).getFirst().symbol().orElseThrow());
        }

        @Test
        @DisplayName("ignores a late segment packet that arrives after its event ended")
        void lateSegmentAfterEnd() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            assertTrue(detector.accept(frame(1000, 3, false, 65535)).isEmpty());
            assertTrue(detector.accept(frame(1000 + 65535, 3, false, 960)).isEmpty());
            assertEquals(1, detector.accept(frame(1000 + 65535, 3, true, 1920)).size());
            assertTrue(detector.accept(frame(1000, 3, false, 65535)).isEmpty(), "an older segment is stale");
            assertEquals(List.of(new TelephoneEventDetector.DetectedEvent(4, Optional.of('4'), 90000, 800, 10, true)),
                    detector.accept(frame(90000, 4, true, 800)));
        }

        @Test
        @DisplayName("reports a tone split into segments as one event with the summed duration")
        void segmented() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            var start = 0xFFFFF000L;
            var detected = new java.util.ArrayList<TelephoneEventDetector.DetectedEvent>();
            for (var packet : new DtmfToneSequence("5", Duration.ofMillis(3000), Duration.ofMillis(70))
                    .packets(48000, Duration.ofMillis(20), 10)) {
                var timestamp = (start + packet.timestampOffset()) & 0xFFFFFFFFL;
                detected.addAll(detector.accept(EncodedFrame.of(MediaKind.AUDIO, packet.event().toBuffer(), timestamp,
                        true)));
            }
            assertEquals(List.of(new TelephoneEventDetector.DetectedEvent(5, Optional.of('5'), start, 144000, 10,
                    true)), detected);
        }

        @Test
        @DisplayName("joins a segment whose last packets were lost, but not a different event at the same offset")
        void segmentBoundaries() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            assertTrue(detector.accept(frame(1000, 3, false, 60000)).isEmpty());
            assertTrue(detector.accept(frame(1000 + 65535, 3, false, 960)).isEmpty());
            assertEquals(List.of(new TelephoneEventDetector.DetectedEvent(3, Optional.of('3'), 1000, 65535 + 1920, 10,
                    true)), detector.accept(frame(1000 + 65535, 3, true, 1920)));
            assertTrue(detector.accept(frame(200000, 4, false, 65535)).isEmpty());
            var split = detector.accept(frame(200000 + 65535, 6, true, 400));
            assertEquals(2, split.size());
            assertEquals(new TelephoneEventDetector.DetectedEvent(4, Optional.of('4'), 200000, 65535, 10, false),
                    split.getFirst());
            assertEquals(200000 + 65535, split.getLast().rtpTimestamp());
            assertEquals(400, split.getLast().duration());
        }

        @Test
        @DisplayName("reports every event of a packed packet at its own start, and joins the later packets of the last")
        void packed() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            var packed = packed(1000, new TelephoneEvent(1, true, 10, 800), new TelephoneEvent(2, false, 10, 160));
            assertEquals(List.of(new TelephoneEventDetector.DetectedEvent(1, Optional.of('1'), 1000, 800, 10, true)),
                    detector.accept(packed));
            assertEquals(OptionalLong.of(1800), detector.pendingTimestamp());
            assertTrue(detector.accept(packed).isEmpty(), "a repeated packed packet reports nothing again");
            assertTrue(detector.accept(frame(1800, 2, false, 320)).isEmpty());
            assertEquals(List.of(new TelephoneEventDetector.DetectedEvent(2, Optional.of('2'), 1800, 480, 10, true)),
                    detector.accept(frame(1800, 2, true, 480)));
            assertTrue(detector.accept(frame(1800, 2, true, 480)).isEmpty());
            assertTrue(detector.accept(packed).isEmpty(), "a late packed packet is stale");
        }

        @Test
        @DisplayName("closes a packed event whose E bit is clear when the next block of the packet starts")
        void packedWithoutEnd() throws PayloadFormatException {
            var detector = new TelephoneEventDetector();
            var result = detector.accept(packed(0xFFFFFF00L, new TelephoneEvent(3, false, 10, 0x200),
                    new TelephoneEvent(4, true, 10, 160), new TelephoneEvent(5, false, 10, 80)));
            assertEquals(List.of(
                    new TelephoneEventDetector.DetectedEvent(3, Optional.of('3'), 0xFFFFFF00L, 0x200, 10, false),
                    new TelephoneEventDetector.DetectedEvent(4, Optional.of('4'), 0x100, 160, 10, true)), result);
            assertEquals(OptionalLong.of(0x1A0), detector.pendingTimestamp());
        }

        @ParameterizedTest
        @MethodSource("com.github.auties00.parley.payload.TelephoneEventTest#sequenceCases")
        @DisplayName("rebuilds random back-to-back tones whether or not the sender packs an end with the next tone")
        void packedFuzz(long seed) throws PayloadFormatException {
            var random = FuzzInputs.random(seed);
            var step = 160;
            var start = random.nextLong(0x100000000L);
            var count = 2 + random.nextInt(8);
            var expected = new java.util.ArrayList<TelephoneEventDetector.DetectedEvent>();
            var durations = new int[count];
            var codes = new int[count];
            var starts = new long[count];
            for (var i = 0; i < count; i++) {
                codes[i] = random.nextInt(16);
                durations[i] = step * (1 + random.nextInt(40));
                starts[i] = start;
                expected.add(new TelephoneEventDetector.DetectedEvent(codes[i],
                        new TelephoneEvent(codes[i], true, 10, 0).symbol(), start, durations[i], 10, true));
                start = (start + durations[i]) & 0xFFFFFFFFL;
            }
            var frames = new java.util.ArrayList<EncodedFrame>();
            var i = 0;
            var shown = 0;
            while (i < count) {
                for (var duration = shown + step; duration < durations[i]; duration += step) {
                    frames.add(frame(starts[i], codes[i], false, duration));
                }
                var group = new java.util.ArrayList<TelephoneEvent>();
                group.add(new TelephoneEvent(codes[i], true, 10, durations[i]));
                var next = i + 1;
                while (next < count && random.nextBoolean()) {
                    var whole = random.nextBoolean();
                    group.add(new TelephoneEvent(codes[next], whole, 10, whole ? durations[next] : step));
                    if (!whole) {
                        break;
                    }
                    next++;
                }
                for (var copy = 0; copy < 3; copy++) {
                    frames.add(packed(starts[i], group.toArray(TelephoneEvent[]::new)));
                }
                shown = group.getLast().end() ? 0 : step;
                i = next;
            }
            var detector = new TelephoneEventDetector();
            var detected = new java.util.ArrayList<TelephoneEventDetector.DetectedEvent>();
            for (var frame : frames) {
                detected.addAll(detector.accept(frame));
            }
            assertEquals(expected, detected);
            assertFalse(detector.pending());
        }

        /// {@return a telephone-event frame that packs several blocks}
        private static EncodedFrame packed(long timestamp, TelephoneEvent... events) {
            var buffer = ByteBuffer.allocate(events.length * 4);
            for (var event : events) {
                buffer.put(event.toBuffer());
            }
            return EncodedFrame.of(MediaKind.AUDIO, buffer.flip(), timestamp, true);
        }

        /// {@return a telephone-event frame}
        private static EncodedFrame frame(long timestamp, int event, boolean end, int duration) {
            return EncodedFrame.of(MediaKind.AUDIO, new TelephoneEvent(event, end, 10, duration).toBuffer(), timestamp,
                    true);
        }
    }
}
