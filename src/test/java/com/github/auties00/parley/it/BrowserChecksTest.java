package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.OptionalLong;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The logic of the browser checks without a browser: the frame sequence rules against hand-made logs, the
/// fingerprint and hash against FIPS 180-2's SHA-256 vector, and the shape of `browser-differences.tsv`.
class BrowserChecksTest {
    private static final Browser CHROME = new Browser.Chrome();

    /// A clip of five frames, the first a key frame, each a distinct byte string.
    private static final Fixture CLIP = new Fixture(MediaKind.VIDEO, List.of(
            new Fixture.Frame(true, bytes("k0")), new Fixture.Frame(false, bytes("d1")),
            new Fixture.Frame(false, bytes("d2")), new Fixture.Frame(false, bytes("d3")),
            new Fixture.Frame(false, bytes("d4"))), Duration.ofMillis(33), 3000);

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /// {@return the log entries of clip frames `positions`, timestamps stepping from `base` one clip step per
    /// position}
    private static List<BrowserChecks.FrameEntry> received(long base, int... positions) {
        var entries = new ArrayList<BrowserChecks.FrameEntry>();
        var first = positions[0];
        for (var position : positions) {
            var frame = CLIP.frames().get(position % CLIP.frames().size());
            entries.add(new BrowserChecks.FrameEntry(BrowserChecks.frameHash(frame.data()),
                    OptionalLong.of((base + (long) (position - first) * CLIP.step()) & 0xFFFFFFFFL),
                    frame.keyFrame() ? "key" : "delta", frame.data().length));
        }
        return entries;
    }

    @Test
    @DisplayName("hashes and fingerprints with SHA-256, as the FIPS 180-2 vector for \"abc\" gives it")
    void sha256Vector() {
        assertEquals("ba7816bf8f01cfea", BrowserChecks.frameHash(bytes("abc")));
        assertEquals("BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD",
                BrowserChecks.sha256Fingerprint(bytes("abc")));
    }

    @Test
    @DisplayName("reads the a=fingerprint lines of a description, upper case, any case of the hash name")
    void fingerprints() {
        assertEquals(Set.of("AB:CD", "EF:01"), BrowserChecks.fingerprints(
                "v=0\r\na=fingerprint:sha-256 ab:cd\r\na=fingerprint:SHA-256 EF:01\r\na=fingerprint:sha-1 00\r\n"));
    }

    /// Nothing resent, so no repeat is explained.
    private static final BrowserChecks.Resent NONE = BrowserChecks.Resent.NONE;

    /// {@return retransmissions on the wire of the given RTP timestamps, once each, that the browser counted}
    private static BrowserChecks.Resent resent(long... timestamps) {
        var counts = new java.util.HashMap<Long, Integer>();
        for (var timestamp : timestamps) {
            counts.merge(timestamp, 1, Integer::sum);
        }
        return new BrowserChecks.Resent(counts, OptionalLong.of(timestamps.length));
    }

    @Nested
    @DisplayName("frames the browser received from the clip")
    class FixtureFrames {
        @Test
        @DisplayName("pass when they follow the clip across its loop, starting anywhere")
        void contiguous() {
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(4_294_965_000L, 3, 4, 5, 6, 7, 8), 0, 6, NONE));
        }

        @Test
        @DisplayName("skip a frame recorded again with its bytes and RTP timestamp when a retransmission carried it")
        void repeat() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            entries.add(1, entries.getFirst());
            entries.add(entries.get(2));
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP, entries, 0, 3,
                    resent(0, 3000)));
        }

        @Test
        @DisplayName("fail when a frame is recorded again and no retransmission of its timestamp is on the wire")
        void sentAgain() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            entries.add(entries.get(1));
            var failure = assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip",
                    CLIP, entries, 0, 3, resent(0)));
            assertTrue(failure.getMessage().contains("sent the frame again as new packets"), failure.getMessage());
        }

        @Test
        @DisplayName("fail when a frame repeats more often than retransmissions of its timestamp are on the wire")
        void repeatedTooOften() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            entries.add(entries.get(1));
            entries.add(entries.get(1));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3, resent(3000)));
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP, entries, 0, 3,
                    resent(3000, 3000)));
        }

        @Test
        @DisplayName("fail when more frames repeat than the browser counted retransmitted packets")
        void moreRepeatsThanTheBrowserCounted() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            entries.add(entries.get(1));
            entries.add(entries.get(2));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3, new BrowserChecks.Resent(java.util.Map.of(3000L, 1, 6000L, 1),
                            OptionalLong.of(1))));
        }

        @Test
        @DisplayName("fail when a frame comes back with another RTP timestamp")
        void replayed() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            var first = entries.getFirst();
            entries.add(new BrowserChecks.FrameEntry(first.hash(), OptionalLong.of(9000), first.type(),
                    first.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 4, resent(0)));
        }

        @Test
        @DisplayName("fail when a frame holds bytes the sender was never given")
        void altered() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            var altered = entries.get(1);
            entries.set(1, new BrowserChecks.FrameEntry(BrowserChecks.frameHash(bytes("d1!")), altered.timestamp(),
                    altered.type(), altered.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3, NONE));
        }

        @Test
        @DisplayName("fail when a frame is missing although no packet was lost, and pass when losses explain it")
        void gap() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 1, 3, 4), 0, 4, NONE));
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 1, 3, 4), 1, 4, NONE));
        }

        @Test
        @DisplayName("fail when more frames are missing than packets were lost, one at least for each")
        void gapsBeyondLoss() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 1, 4, 5), 1, 4, NONE));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 2, 4, 6), 2, 4, NONE));
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 2, 4, 6), 3, 4, NONE));
        }

        @Test
        @DisplayName("fail when the frame after a gap has not the RTP timestamp of its place in the clip")
        void gapTimestamp() {
            var entries = new ArrayList<>(received(0, 0, 1, 3, 4));
            // Frame 3 of the clip, two steps after frame 1, with the timestamp of the frame right after frame 1
            var after = entries.get(2);
            entries.set(2, new BrowserChecks.FrameEntry(after.hash(), OptionalLong.of(6000), after.type(),
                    after.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 5, 4, NONE));
            // A frame whose timestamp says it is three frames on, while its bytes are those of the second
            var wrong = new ArrayList<>(received(0, 0, 1));
            var frame3 = received(0, 3).getFirst();
            wrong.add(new BrowserChecks.FrameEntry(frame3.hash(), OptionalLong.of(12000), frame3.type(),
                    frame3.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    wrong, 5, 3, NONE));
        }

        @Test
        @DisplayName("fail when the RTP timestamp does not step by the clip's frame interval")
        void timestamp() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            var last = entries.get(2);
            entries.set(2, new BrowserChecks.FrameEntry(last.hash(), OptionalLong.of(6001), last.type(),
                    last.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3, NONE));
        }

        @Test
        @DisplayName("fail when the browser sees a key frame as a delta frame")
        void keyFlag() {
            var entries = new ArrayList<>(received(0, 4, 5, 6));
            var key = entries.get(1);
            entries.set(1, new BrowserChecks.FrameEntry(key.hash(), key.timestamp(), "delta", key.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3, NONE));
        }

        @Test
        @DisplayName("fail when fewer frames arrived than the scenario needs")
        void tooFew() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 1), 0, 3, NONE));
        }
    }

    /// No frame may be missing.
    private static final java.util.function.LongPredicate NOTHING = _ -> false;

    @Nested
    @DisplayName("frames Parley received from the browser")
    class SameFrames {
        @Test
        @DisplayName("pass for a run of the sent frames up to the last one, whatever the RTP timestamp offset")
        void run() {
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "clip", received(0, 0, 1, 2, 3, 4),
                    received(123_456, 2, 3, 4), 3, NOTHING));
        }

        @Test
        @DisplayName("pass when the browser's record begins after Parley's first frames")
        void lateRecord() {
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "clip", received(0, 2, 3, 4),
                    received(77, 0, 1, 2, 3, 4), 3, NOTHING));
        }

        @Test
        @DisplayName("fail when the two lists share no frame")
        void disjoint() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1), received(0, 3, 4), 2, NOTHING));
        }

        @Test
        @DisplayName("fail when the last frames the browser sent never arrived")
        void lostTail() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 1, 2, 3), 3, NOTHING));
        }

        @Test
        @DisplayName("pass when every missing frame's packet came late on the wire, and fail when one came in time")
        void excused() {
            // The frames of timestamps 3000 and 9000 are missing, in the middle, and 9000 and 12000 at the end
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "clip", received(0, 0, 1, 2, 3, 4),
                    received(0, 0, 2, 4), 3, Set.of(3000L, 9000L)::contains));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 0, 2, 4), 3, Set.of(3000L)::contains));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 0, 1, 2), 3, Set.of(9000L)::contains));
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "clip", received(0, 0, 1, 2, 3, 4),
                    received(0, 0, 1, 2), 3, Set.of(9000L, 12000L)::contains));
        }

        @Test
        @DisplayName("find a missing frame among frames with equal bytes by its RTP timestamp")
        void equalBytes() {
            var silent = new ArrayList<BrowserChecks.FrameEntry>();
            for (var index = 0; index < 6; index++) {
                silent.add(new BrowserChecks.FrameEntry("5a5a", OptionalLong.of(index * 960L), "audio", 3));
            }
            var received = new ArrayList<>(silent);
            received.remove(3);
            var arrived = received.stream().map(entry -> entry.timestamp().getAsLong()).toList();
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "silence", silent,
                    received, 4, NOTHING));
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "silence", silent, received, 4,
                    timestamp -> !arrived.contains(timestamp)));
        }

        @Test
        @DisplayName("fail when a frame in the middle is missing")
        void lostMiddle() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 1, 3, 4), 3, NOTHING));
        }

        @Test
        @DisplayName("fail when Parley flags a frame differently from the browser")
        void keyFlag() {
            var entries = new ArrayList<>(received(0, 0, 1));
            var key = entries.getFirst();
            entries.set(0, new BrowserChecks.FrameEntry(key.hash(), key.timestamp(), "delta", key.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1), entries, 2, NOTHING));
        }
    }

    @Test
    @DisplayName("parses the page's frame log, an absent RTP timestamp included")
    void parseLog() {
        assertEquals(List.of(new BrowserChecks.FrameEntry("00ff", OptionalLong.of(4294967295L), "key", 12),
                        new BrowserChecks.FrameEntry("0aff", OptionalLong.empty(), "audio", 3)),
                BrowserChecks.FrameEntry.parse("00ff 4294967295 key 12\n0aff <absent> audio 3\n"));
    }

    /// Two retransmission packets on SSRC 8 with the padding bit, and no other.
    private static final java.util.Optional<BrowserChecks.Probes> TWO = java.util.Optional.of(
            new BrowserChecks.Probes(8, 2, List.of(), List.of()));

    @Nested
    @DisplayName("the counters of a browser's stream against Parley's")
    class InboundCounters {
        @Test
        @DisplayName("name the packets Parley left out in one line when they are the probes the wire shows")
        void probes() {
            assertEquals(List.of("SSRC 7: the browser sent 2 packets more than Parley counted received or lost "
                            + "(packetsSent 102, packetsReceived 100, packetsLost 0), as many as the wire shows of "
                            + "its retransmission SSRC 8 with the padding bit (2), before the stream's first packet "
                            + "(0) and after it (0 of 0), whose payloads with their original sequence numbers add up "
                            + "to the 0 payload bytes more (bytesSent 5000, bytesReceived 5000), with 500 header and "
                            + "padding bytes more (headerBytesSent 3000, headerBytesReceived 2500), at least the "
                            + "12-byte fixed RTP header of RFC 3550 section 5.1 for each"),
                    BrowserChecks.inboundMismatches("7", 102, 5000, OptionalLong.of(3000), 100, 0, 5000, 2500, TWO));
        }

        @Test
        @DisplayName("take the payload of the probes before the stream's first packet as the bytes Parley left out")
        void earlyPayload() {
            var early = java.util.Optional.of(new BrowserChecks.Probes(8, 4, List.of(600, 600, 700, 700, 700, 700),
                    List.of(900)));
            var lines = BrowserChecks.inboundMismatches("7", 110, 9000, OptionalLong.of(3000), 100, 0, 5000, 2800,
                    early);
            assertEquals(1, lines.size(), lines.toString());
            assertTrue(lines.getFirst().contains("after it (0 of 1), whose payloads with their original sequence "
                    + "numbers add up to the 4000 payload bytes more (bytesSent 9000, bytesReceived 5000)"), lines
                    .toString());
            // 12 bytes fewer: the six early packets without their 2-byte original sequence numbers
            assertTrue(BrowserChecks.inboundMismatches("7", 110, 8988, OptionalLong.of(3000), 100, 0, 5000, 2800,
                    early).getFirst().contains("without their original sequence numbers"));
            assertEquals(3, BrowserChecks.inboundMismatches("7", 110, 9100, OptionalLong.of(3000), 100, 0, 5000,
                    2800, early).size());
        }

        @Test
        @DisplayName("take later probes as left out only when as many of them carry exactly the missing payload bytes")
        void laterPayload() {
            var later = java.util.Optional.of(new BrowserChecks.Probes(8, 2, List.of(), List.of(300, 500, 650, 200)));
            var lines = BrowserChecks.inboundMismatches("7", 105, 6000, OptionalLong.of(3000), 100, 0, 5000, 2800,
                    later);
            assertEquals(1, lines.size(), lines.toString());
            assertTrue(lines.getFirst().contains("after it (3 of 4)"), lines.toString());
            // No three of the four add up to 1100 bytes, with or without their sequence numbers
            assertEquals(3, BrowserChecks.inboundMismatches("7", 105, 6100, OptionalLong.of(3000), 100, 0, 5000,
                    2800, later).size());
            // Parley counted one packet more than it received: then four probes were left out, two of them later,
            // and no two later ones carry the 1000 bytes
            assertEquals(3, BrowserChecks.inboundMismatches("7", 105, 6000, OptionalLong.of(3000), 101, 0, 5000,
                    2800, later).size());
        }

        @Test
        @DisplayName("name each counter apart when the missing packets are not the probes the wire shows")
        void notTheProbes() {
            // Parley counted one packet too many beside the two probes it left out
            var overCount = BrowserChecks.inboundMismatches("7", 102, 5000, OptionalLong.of(3000), 101, 0, 5000,
                    2500, TWO);
            assertEquals(List.of("the browser's packetsSent against Parley's packetsReceived + packetsLost, SSRC 7 "
                    + "(the wire shows 2 retransmission packets with the padding bit, 0 without it before the "
                    + "stream's first packet and 0 after it): expected 102 but was 101", "the browser's "
                    + "headerBytesSent against Parley's headerBytesReceived, SSRC 7: expected 3000 but was 2500"),
                    overCount);
            assertEquals(2, BrowserChecks.inboundMismatches("7", 102, 5000, OptionalLong.of(3000), 100, 0, 5000,
                    2500, java.util.Optional.empty()).size());
        }

        @Test
        @DisplayName("name each counter apart when Parley counted more packets than the browser sent")
        void overCount() {
            assertEquals(List.of("the browser's packetsSent against Parley's packetsReceived + packetsLost, SSRC 7 "
                            + "(the wire shows 2 retransmission packets with the padding bit, 0 without it before "
                            + "the stream's first packet and 0 after it): expected 100 but was 102"),
                    BrowserChecks.inboundMismatches("7", 100, 5000, OptionalLong.of(3000), 102, 0, 5000, 3000, TWO));
        }

        @Test
        @DisplayName("name each counter apart when the missing header bytes cannot hold a header per packet")
        void tooFewHeaderBytes() {
            var lines = BrowserChecks.inboundMismatches("7", 102, 5000, OptionalLong.of(3000), 100, 0, 5000, 2990,
                    TWO);
            assertEquals(2, lines.size(), lines.toString());
            assertTrue(lines.getFirst().startsWith("the browser's packetsSent against"), lines.toString());
            assertTrue(BrowserChecks.inboundMismatches("7", 102, 5000, OptionalLong.empty(), 100, 0, 5000, 2990, TWO)
                    .getFirst().startsWith("the browser's packetsSent against"));
        }

        @Test
        @DisplayName("report nothing when the counters agree")
        void agree() {
            assertEquals(List.of(), BrowserChecks.inboundMismatches("7", 100, 5000, OptionalLong.of(3000), 99, 1,
                    5000, 3000, TWO));
        }

        @Test
        @DisplayName("sort the retransmissions by the padding bit and by whether the stream's first packet came")
        void countProbes() {
            var packets = List.of(received(8, false), received(8, true), received(7, false), received(8, true),
                    received(8, false), received(9, true));
            assertEquals(new BrowserChecks.Probes(8, 2, List.of(270), List.of(270)),
                    BrowserChecks.Probes.of(packets, 7, 8, 10));
        }

        @Test
        @DisplayName("find a given number of sizes with a given sum")
        void sums() {
            var sizes = new int[]{300, 500, 700, 200};
            assertTrue(BrowserChecks.sums(sizes, 3, 1000));
            assertTrue(BrowserChecks.sums(sizes, 4, 1700));
            assertTrue(BrowserChecks.sums(sizes, 0, 0));
            assertTrue(!BrowserChecks.sums(sizes, 3, 1100));
            assertTrue(!BrowserChecks.sums(sizes, 2, 1700));
            assertTrue(!BrowserChecks.sums(sizes, 0, 5));
        }

        @Test
        @DisplayName("know the SRTP tag of each IANA profile name")
        void tags() {
            assertEquals(java.util.OptionalInt.of(10), BrowserChecks.tagLength("SRTP_AES128_CM_HMAC_SHA1_80"));
            assertEquals(java.util.OptionalInt.of(4), BrowserChecks.tagLength("SRTP_AES128_CM_HMAC_SHA1_32"));
            assertEquals(java.util.OptionalInt.of(16), BrowserChecks.tagLength("SRTP_AEAD_AES_256_GCM"));
            assertEquals(java.util.OptionalInt.empty(), BrowserChecks.tagLength("SRTP_NULL"));
        }
    }

    /// {@return a packet Parley received on `ssrc`, as the wire tap records it}
    private static WireTapStack.Packet received(long ssrc, boolean padding) {
        return new WireTapStack.Packet(WireTapStack.Direction.RECEIVED, 0, ssrc, 96, 1, 0, false, padding, 300, 20);
    }

    /// {@return a packet Parley sent, as the wire tap records it}
    private static WireTapStack.Packet sent(long ssrc, int payloadType, int sequence, long timestamp, int header) {
        return new WireTapStack.Packet(WireTapStack.Direction.SENT, 0, ssrc, payloadType, sequence, timestamp, false,
                false, header + 100, header);
    }

    /// {@return a packet Parley sent with the marker bit, as the wire tap records it}
    private static WireTapStack.Packet marked(long ssrc, int payloadType, int sequence, long timestamp) {
        return new WireTapStack.Packet(WireTapStack.Direction.SENT, 0, ssrc, payloadType, sequence, timestamp, true,
                false, 120, 20);
    }

    @Nested
    @DisplayName("the DTLS records on the wire")
    class Dtls {
        /// {@return a DTLS record of `type` and `epoch` around `fragment` (RFC 6347 section 4.1)}
        private static byte[] record(int type, int epoch, byte[] fragment) {
            var record = java.nio.ByteBuffer.allocate(13 + fragment.length);
            record.put((byte) type).putShort((short) 0xFEFD).putShort((short) epoch).put(new byte[6])
                    .putShort((short) fragment.length).put(fragment);
            return record.array();
        }

        /// {@return a handshake fragment of a ClientHello (RFC 6347 section 4.2.2) holding `body` from `offset`}
        private static byte[] handshake(byte[] body, int offset, int length) {
            var fragment = java.nio.ByteBuffer.allocate(12 + length);
            fragment.put((byte) 1).put(u24(body.length)).putShort((short) 0).put(u24(offset)).put(u24(length))
                    .put(body, offset, length);
            return fragment.array();
        }

        private static byte[] u24(int value) {
            return new byte[]{(byte) (value >> 16), (byte) (value >> 8), (byte) value};
        }

        /// {@return a ClientHello body laid out as RFC 6347 section 4.2.1 and RFC 8446 section 4.1.2 give it, with
        /// a `supported_versions` extension (43) listing `versions` after an unrelated extension}
        private static byte[] clientHello(int... versions) {
            var body = java.nio.ByteBuffer.allocate(200);
            body.putShort((short) 0xFEFD).put(new byte[32]);
            body.put((byte) 0);
            body.put((byte) 0);
            body.putShort((short) 2).putShort((short) 0x1301);
            body.put((byte) 1).put((byte) 0);
            var extensions = java.nio.ByteBuffer.allocate(100);
            // supported_groups (10) with x25519 first
            extensions.putShort((short) 10).putShort((short) 4).putShort((short) 2).putShort((short) 29);
            extensions.putShort((short) 43).putShort((short) (1 + 2 * versions.length))
                    .put((byte) (2 * versions.length));
            for (var version : versions) {
                extensions.putShort((short) version);
            }
            extensions.flip();
            body.putShort((short) extensions.remaining()).put(extensions);
            return Arrays.copyOf(body.array(), body.position());
        }

        private static List<WireTapStack.DtlsRecord> parse(byte[] datagram) {
            var buffer = java.nio.ByteBuffer.wrap(datagram);
            return WireTapStack.parseDtls(WireTapStack.Direction.RECEIVED, buffer, 0, datagram.length);
        }

        @Test
        @DisplayName("reads the versions of the JDK's own DTLS 1.2 ClientHello")
        void jdkClientHello() throws Exception {
            var context = javax.net.ssl.SSLContext.getInstance("DTLSv1.2");
            context.init(null, null, null);
            var engine = context.createSSLEngine("peer", 4433);
            engine.setUseClientMode(true);
            engine.setEnabledProtocols(new String[]{"DTLSv1.2"});
            engine.beginHandshake();
            var out = java.nio.ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
            while (out.position() == 0) {
                Runnable task;
                while ((task = engine.getDelegatedTask()) != null) {
                    task.run();
                }
                engine.wrap(java.nio.ByteBuffer.allocate(0), out);
            }
            out.flip();
            var records = WireTapStack.parseDtls(WireTapStack.Direction.RECEIVED, out, 0, out.limit());
            assertEquals(1, records.size(), "records: " + records);
            assertEquals(List.of(Set.of(WireTapStack.DTLS_1_2)),
                    WireTapStack.offeredVersions(records, WireTapStack.Direction.RECEIVED));
        }

        @Test
        @DisplayName("reassembles a ClientHello sent in two fragments and reads its supported_versions")
        void fragmented() {
            var body = clientHello(0xFEFC, 0xFEFD);
            var first = record(22, 0, handshake(body, 0, 30));
            var second = record(22, 0, handshake(body, 30, body.length - 30));
            var records = new ArrayList<WireTapStack.DtlsRecord>(parse(first));
            assertEquals(List.of(), WireTapStack.offeredVersions(records, WireTapStack.Direction.RECEIVED));
            records.addAll(parse(second));
            assertEquals(List.of(Set.of(0xFEFC, 0xFEFD)),
                    WireTapStack.offeredVersions(records, WireTapStack.Direction.RECEIVED));
            assertEquals(List.of(), WireTapStack.offeredVersions(records, WireTapStack.Direction.SENT));
        }

        @Test
        @DisplayName("keeps epoch 0 fragments only, reads alerts from them, and stops at a DTLS 1.3 unified header")
        void records() {
            var datagram = java.nio.ByteBuffer.allocate(64);
            datagram.put(record(21, 0, new byte[]{2, 42})).put(record(23, 1, new byte[]{9, 9, 9}));
            datagram.put(new byte[]{0x2C, 0, 0, 0, 0});
            var records = parse(Arrays.copyOf(datagram.array(), datagram.position()));
            assertEquals(2, records.size());
            assertEquals(0, records.get(1).fragment().length);
            var alerts = WireTapStack.alerts(records, WireTapStack.Direction.RECEIVED);
            assertEquals(1, alerts.size());
            assertEquals(List.of(2, 42), List.of(alerts.getFirst()[0], alerts.getFirst()[1]));
            assertEquals(List.of(), WireTapStack.alerts(records, WireTapStack.Direction.SENT));
            // A record whose length runs past the datagram ends it, and RTP is no DTLS
            assertEquals(List.of(), parse(Arrays.copyOf(record(22, 0, new byte[10]), 20)));
            assertEquals(List.of(), parse(new byte[]{(byte) 0x80, 96, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}));
        }
    }

    @Nested
    @DisplayName("the sequence numbers and fingerprints on the wire")
    class Sequences {
        @Test
        @DisplayName("fail on a datagram sent twice or a skipped sequence number, per SSRC, and on no packet at all")
        void sequences() {
            assertEquals(List.of(), BrowserChecks.sequenceMismatches(List.of(sent(1, 96, 65535, 0, 20),
                    sent(2, 97, 7, 0, 20), sent(1, 96, 0, 3000, 20), received(1, false), sent(2, 97, 8, 0, 20))));
            var repeated = BrowserChecks.sequenceMismatches(List.of(sent(1, 96, 5, 0, 20), sent(1, 96, 5, 0, 20)));
            assertEquals(1, repeated.size());
            assertTrue(repeated.getFirst().contains("the same datagram sent again"), repeated.toString());
            assertEquals(1, BrowserChecks.sequenceMismatches(List.of(sent(1, 96, 5, 0, 20),
                    sent(1, 96, 7, 0, 20))).size());
            assertEquals(List.of("Parley sent no RTP packet"),
                    BrowserChecks.sequenceMismatches(List.of(received(1, false))));
        }

        @Test
        @DisplayName("change only the last byte of every fingerprint, keeping the form RFC 8122 gives it")
        void wrongFingerprint() {
            var sdp = "v=0\r\na=fingerprint:sha-256 AB:CD:EF\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
                    + "a=fingerprint:sha-512 01:02:FF\r\n";
            assertEquals("v=0\r\na=fingerprint:sha-256 AB:CD:10\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
                    + "a=fingerprint:sha-512 01:02:00\r\n", BrowserChecks.wrongFingerprint(sdp));
            assertThrows(AssertionError.class, () -> BrowserChecks.wrongFingerprint("v=0\r\n"));
        }

        @Test
        @DisplayName("read the states of the page's transports and connection")
        void states() {
            var reply = "dtls=failed,new\nconnection=failed\nseen=new,connecting,failed";
            assertEquals(Set.of("failed", "new"), BrowserChecks.states(reply, "dtls"));
            assertEquals(Set.of("failed", "new", "connecting"), BrowserChecks.states(reply));
            assertEquals(Set.of(), BrowserChecks.states("dtls=\nconnection=new", "dtls"));
            assertTrue(!BrowserChecks.states("dtls=new\nconnection=disconnected\nseen=").contains("connected"));
        }
    }

    @Nested
    @DisplayName("the wire tap")
    class Wire {
        @Test
        @DisplayName("reads the RTP header of a datagram, its CSRC list and extension block included, and nothing else")
        void parse() {
            var datagram = java.nio.ByteBuffer.allocate(40);
            datagram.put(new byte[]{(byte) 0x91, (byte) 0xE0, 0x12, 0x34, 0, 0, 0x0B, (byte) 0xB8, 0, 0, 0, 7});
            datagram.putInt(99);
            datagram.put(new byte[]{(byte) 0xBE, (byte) 0xDE, 0, 1, 0x10, 1, 0, 0});
            datagram.flip();
            var packet = WireTapStack.parse(WireTapStack.Direction.SENT, 5, datagram, 0, datagram.limit());
            assertEquals(new WireTapStack.Packet(WireTapStack.Direction.SENT, 5, 7, 96, 0x1234, 3000, true, false, 24,
                    24), packet);
            // An RTCP packet, a DTLS record and a STUN message are no RTP packets
            for (var first : new byte[][]{{(byte) 0x80, (byte) 200}, {22, (byte) 0xFE}, {0, 1}}) {
                var other = java.nio.ByteBuffer.allocate(20).put(first).position(20).flip();
                assertEquals(null, WireTapStack.parse(WireTapStack.Direction.SENT, 0, other, 0, 20));
            }
        }

        /// {@return a packet of SSRC 9 Parley received at `millis`, with sequence number `index` and RTP timestamp
        /// `index` 20 ms frames at 48 kHz}
        private static WireTapStack.Packet audio(int index, long millis) {
            return new WireTapStack.Packet(WireTapStack.Direction.RECEIVED, millis * 1_000_000L, 9, 111, index,
                    index * 960L, false, false, 60, 12);
        }

        @Test
        @DisplayName("take a packet as late only when its first copy arrived after the instant the playout gave it")
        void passed() {
            var packets = new ArrayList<WireTapStack.Packet>();
            // 20 ms frames arriving on time and delivered 40 ms later, the recorder reading two of them 15 ms late
            var deliveries = new ArrayList<long[]>();
            for (var index = 0; index < 10; index++) {
                packets.add(audio(index, index * 20L));
                deliveries.add(new long[]{index * 960L, (index * 20L + 40 + (index % 4 == 1 ? 15 : 0)) * 1_000_000L});
            }
            assertEquals(Set.of(), BrowserChecks.passedTimestamps(packets, 9, deliveries, 48000));
            // Packet 4 arrives 10 ms after its instant of 120 ms and is skipped; packet 6 arrives 10 ms before its
            // instant of 160 ms and is skipped all the same
            packets.set(4, audio(4, 130));
            packets.set(6, audio(6, 150));
            deliveries.remove(6);
            deliveries.remove(4);
            assertEquals(Set.of(4 * 960L), BrowserChecks.passedTimestamps(packets, 9, deliveries, 48000));
            // A copy that came in time excuses nothing, and another SSRC has nothing late
            packets.add(audio(4, 80));
            assertEquals(Set.of(), BrowserChecks.passedTimestamps(packets, 9, deliveries, 48000));
            assertEquals(1, BrowserChecks.duplicatePackets(packets, 9));
            assertEquals(Set.of(), BrowserChecks.passedTimestamps(packets, 10, deliveries, 48000));
            assertEquals(Set.of(), BrowserChecks.passedTimestamps(packets, 9, List.of(), 48000));
            assertEquals(Set.of(0L, 960L, 1920L, 2880L, 3840L), BrowserChecks.arrivedTimestamps(packets.subList(0, 5),
                    9));
        }

        @Test
        @DisplayName("place the instants across the RTP timestamp's wrap, and follow a playout whose delay moves")
        void passedAcrossWrapAndDelay() {
            var last = 0xFFFFFFFFL - 959;
            // Frames at RTP timestamps 2^32 - 960 and 0 delivered at 100 and 120 ms: the frame at 960 is due at 140 ms
            var deliveries = List.of(new long[]{last, 100_000_000L}, new long[]{0, 120_000_000L});
            var late = List.of(new WireTapStack.Packet(WireTapStack.Direction.RECEIVED, 150_000_000L, 9, 111, 2, 960,
                    false, false, 60, 12));
            assertEquals(Set.of(960L), BrowserChecks.passedTimestamps(late, 9, deliveries, 48000));
            var early = List.of(new WireTapStack.Packet(WireTapStack.Direction.RECEIVED, 130_000_000L, 9, 111, 2, 960,
                    false, false, 60, 12));
            assertEquals(Set.of(), BrowserChecks.passedTimestamps(early, 9, deliveries, 48000));
            // Three seconds on, the playout delivers 60 ms later than it did at first: only its schedule then counts
            var moved = new ArrayList<long[]>();
            for (var index = 0; index < 200; index++) {
                moved.add(new long[]{index * 960L, (index * 20L + (index < 100 ? 40 : 100)) * 1_000_000L});
            }
            assertEquals(Set.of(), BrowserChecks.passedTimestamps(List.of(audio(180, 180 * 20L + 90)), 9, moved,
                    48000));
            assertEquals(Set.of(20 * 960L), BrowserChecks.passedTimestamps(List.of(audio(20, 20 * 20L + 50)), 9,
                    moved, 48000));
        }

        @Test
        @DisplayName("fail when a frame goes out again on its own stream, or a sequence number is skipped")
        void sentOnce() {
            var section = new BrowserChecks.Section(96, Set.of(97), 2, false);
            var good = List.of(sent(5, 96, 1, 0, 20), sent(5, 96, 2, 0, 20), sent(5, 96, 3, 3000, 20),
                    sent(6, 97, 50, 0, 20), sent(5, 96, 4, 6000, 20));
            assertDoesNotThrow(() -> BrowserChecks.assertSentOnce("clip", good, 5, section, true));
            var again = List.of(sent(5, 96, 1, 0, 20), sent(5, 96, 2, 3000, 20), sent(5, 96, 3, 0, 20));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSentOnce("clip", again, 5, section, true));
            var skipped = List.of(sent(5, 96, 1, 0, 20), sent(5, 96, 3, 3000, 20));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSentOnce("clip", skipped, 5, section,
                    true));
        }

        @Test
        @DisplayName("fail when a video frame's packets go out again right after the marker bit ended it")
        void sentAgainAfterMarker() {
            var section = new BrowserChecks.Section(96, Set.of(97), 2, false);
            var again = List.of(sent(5, 96, 1, 0, 20), marked(5, 96, 2, 0), sent(5, 96, 3, 0, 20),
                    marked(5, 96, 4, 0));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSentOnce("clip", again, 5, section, true));
            // For audio the marker bit starts a talkspurt
            var talkspurt = List.of(marked(5, 96, 1, 0), sent(5, 96, 2, 960, 20));
            assertDoesNotThrow(() -> BrowserChecks.assertSentOnce("clip", talkspurt, 5, section, false));
        }

        @Test
        @DisplayName("bound the packets of each frame by its length and each header by the extensions negotiated")
        void cost() {
            var section = new BrowserChecks.Section(96, Set.of(97), 2, false);
            var frames = List.of(new BrowserChecks.FrameEntry("aa", OptionalLong.of(0), "key", 2500),
                    new BrowserChecks.FrameEntry("bb", OptionalLong.of(3000), "delta", 300));
            var inbound = java.util.Map.of("packetsReceived", "5", "retransmittedPacketsReceived", "1",
                    "headerBytesReceived", "200");
            var good = List.of(sent(5, 96, 1, 0, 40), sent(5, 96, 2, 0, 40), sent(5, 96, 3, 0, 40),
                    sent(5, 96, 4, 3000, 40));
            assertDoesNotThrow(() -> BrowserChecks.assertCost("clip", frames, good, 5, section, inbound));
            var split = new ArrayList<>(good);
            split.add(sent(5, 96, 5, 3000, 40));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertCost("clip", frames, split, 5, section,
                    inbound));
            var header = List.of(sent(5, 96, 1, 0, 60));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertCost("clip", frames, header, 5, section,
                    inbound));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertCost("clip", frames, good, 5, section,
                    java.util.Map.of("packetsReceived", "6", "retransmittedPacketsReceived", "0")));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertCost("clip", frames, good, 5, section,
                    java.util.Map.of("packetsReceived", "4", "headerBytesReceived", "300")));
        }

        @Test
        @DisplayName("take the longest header from RFC 8285's element sizes")
        void maximumHeader() {
            assertEquals(12, BrowserChecks.maximumHeader(0, false));
            assertEquals(12 + 4 + 36, BrowserChecks.maximumHeader(2, false));
            assertEquals(12 + 4 + 516, BrowserChecks.maximumHeader(2, true));
        }

        @Test
        @DisplayName("read the payload types, extensions and two-byte permission of an answer's section")
        void section() {
            var sdp = "v=0\r\na=extmap-allow-mixed\r\nm=video 9 UDP/TLS/RTP/SAVPF 96 97\r\na=mid:1\r\n"
                    + "a=extmap:1 urn:ietf:params:rtp-hdrext:sdes:mid\r\na=extmap:3 urn:x\r\n"
                    + "a=rtpmap:96 VP8/90000\r\na=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n";
            var section = BrowserInterop.section(sdp, "1");
            assertEquals(new BrowserChecks.Section(96, Set.of(97), 2, true),
                    BrowserChecks.Section.of(sdp, section, "VP8/90000"));
            assertThrows(AssertionError.class, () -> BrowserChecks.Section.of(sdp, section, "VP9/90000"));
        }
    }

    @Nested
    @DisplayName("the ledger")
    class Ledger {
        private java.nio.file.Path directory;

        @org.junit.jupiter.api.BeforeEach
        void directory() throws java.io.IOException {
            directory = java.nio.file.Files.createTempDirectory("parley-ledger-");
            BrowserChecks.ledgerDirectory = directory;
        }

        @org.junit.jupiter.api.AfterEach
        void restore() {
            BrowserChecks.ledgerDirectory = BrowserChecks.LEDGER;
        }

        private List<String> rows() throws java.io.IOException {
            return java.nio.file.Files.readAllLines(directory.resolve("chrome.tsv")).stream()
                    .filter(line -> !line.startsWith("#")).map(line -> {
                        var fields = line.split("\t");
                        return fields[1] + " " + fields[2];
                    }).toList();
        }

        @Test
        @DisplayName("writes each planned judgement, then its outcome, and the ones a failure left not reached")
        void outcomes() throws Exception {
            BrowserChecks.begin(CHROME, "scenario");
            BrowserChecks.plan("a", "b", "c");
            BrowserChecks.judge("a", "judge", () -> "fine");
            assertThrows(AssertionError.class, () -> BrowserChecks.judge("b", "judge", () -> {
                throw new AssertionError("wrong");
            }));
            BrowserChecks.end(false, true);
            assertEquals(List.of("a planned", "b planned", "c planned", "a agreed", "b failed", "c not reached"),
                    rows());
        }

        @Test
        @DisplayName("marks a judgement an approved difference let through, and the rest of a skipped scenario")
        void letThroughAndSkipped() throws Exception {
            BrowserChecks.begin(CHROME, "scenario");
            BrowserChecks.plan("a", "b");
            BrowserChecks.judge("a", "judge", () -> {
                BrowserChecks.difference("stats.x", true, "absent");
                return "fine";
            });
            BrowserChecks.end(true, false);
            assertEquals(List.of("a planned", "b planned", "- difference", "a let through", "b skipped"), rows());
        }

        @Test
        @DisplayName("writes a row per comparison beside the judgement's outcome")
        void comparisons() throws Exception {
            BrowserChecks.begin(CHROME, "scenario");
            BrowserChecks.plan("counters");
            assertThrows(AssertionError.class, () -> BrowserChecks.judge("counters", "judge", () -> {
                BrowserChecks.compared("counters", true, "messages: both 2");
                BrowserChecks.compared("counters", false, "bytes: expected 4 but was 5");
                throw new AssertionError("differ");
            }));
            BrowserChecks.end(false, true);
            assertEquals(List.of("counters planned", "counters compared", "counters compared", "counters failed"),
                    rows());
            var details = java.nio.file.Files.readAllLines(directory.resolve("chrome.tsv")).stream()
                    .filter(line -> line.contains("\tcompared\t")).map(line -> line.split("\t")[4]).toList();
            assertEquals(List.of("agreed: messages: both 2", "failed: bytes: expected 4 but was 5"), details);
        }

        @Test
        @DisplayName("fails a passing scenario that left a planned judgement unmade, and refuses an unplanned one")
        void unmade() throws Exception {
            BrowserChecks.begin(CHROME, "scenario");
            BrowserChecks.plan("a");
            assertThrows(IllegalStateException.class, () -> BrowserChecks.judge("z", "judge", () -> "x"));
            assertThrows(AssertionError.class, () -> BrowserChecks.end(false, false));
        }
    }

    @Nested
    @DisplayName("browser-differences.tsv")
    class Differences {
        @Test
        @DisplayName("names known browsers, one row per id and browser, with a reason")
        void rows() {
            var names = new HashSet<String>();
            Browser.all().forEach(browser -> names.add(browser.name()));
            var seen = new HashSet<String>();
            for (var row : BrowserDifferences.rows()) {
                assertTrue(names.contains(row.browser()), "unknown browser: " + row);
                assertTrue(seen.add(row.id() + " " + row.browser()), "a second row: " + row);
                assertTrue(row.reason().length() > 40, "a reason the owner can judge: " + row);
            }
        }

        @Test
        @DisplayName("skips only scenarios BrowserInterop has")
        void tests() {
            var methods = Arrays.stream(BrowserInterop.class.getDeclaredMethods()).map(Method::getName).toList();
            for (var row : BrowserDifferences.rows()) {
                if (row.tests().equals("-")) {
                    continue;
                }
                var glob = FileSystems.getDefault().getPathMatcher("glob:" + row.tests());
                assertTrue(methods.stream().anyMatch(name -> glob.matches(java.nio.file.Path.of(name))),
                        "the row skips no scenario: " + row);
            }
        }
    }
}
