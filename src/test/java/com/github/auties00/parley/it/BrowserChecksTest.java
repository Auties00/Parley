package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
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

    @BeforeAll
    static void offTheLedger() {
        BrowserChecks.offTheLedger = true;
    }

    @AfterAll
    static void backOnTheLedger() {
        BrowserChecks.offTheLedger = false;
    }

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

    @Nested
    @DisplayName("frames the browser received from the clip")
    class FixtureFrames {
        @Test
        @DisplayName("pass when they follow the clip across its loop, starting anywhere")
        void contiguous() {
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(4_294_965_000L, 3, 4, 5, 6, 7, 8), 0, 6));
        }

        @Test
        @DisplayName("skip a frame the browser recorded again with its bytes and RTP timestamp")
        void repeat() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            entries.add(1, entries.getFirst());
            entries.add(entries.get(2));
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP, entries, 0, 3));
        }

        @Test
        @DisplayName("fail when a frame comes back with another RTP timestamp")
        void replayed() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            var first = entries.getFirst();
            entries.add(new BrowserChecks.FrameEntry(first.hash(), OptionalLong.of(9000), first.type(),
                    first.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 4));
        }

        @Test
        @DisplayName("fail when a frame holds bytes the sender was never given")
        void altered() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            var altered = entries.get(1);
            entries.set(1, new BrowserChecks.FrameEntry(BrowserChecks.frameHash(bytes("d1!")), altered.timestamp(),
                    altered.type(), altered.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3));
        }

        @Test
        @DisplayName("fail when a frame is missing although no packet was lost, and pass when losses explain it")
        void gap() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 1, 3, 4), 0, 4));
            assertDoesNotThrow(() -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 1, 3, 4), 2, 4));
        }

        @Test
        @DisplayName("fail when the RTP timestamp does not step by the clip's frame interval")
        void timestamp() {
            var entries = new ArrayList<>(received(0, 0, 1, 2));
            var last = entries.get(2);
            entries.set(2, new BrowserChecks.FrameEntry(last.hash(), OptionalLong.of(6001), last.type(),
                    last.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3));
        }

        @Test
        @DisplayName("fail when the browser sees a key frame as a delta frame")
        void keyFlag() {
            var entries = new ArrayList<>(received(0, 4, 5, 6));
            var key = entries.get(1);
            entries.set(1, new BrowserChecks.FrameEntry(key.hash(), key.timestamp(), "delta", key.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    entries, 0, 3));
        }

        @Test
        @DisplayName("fail when fewer frames arrived than the scenario needs")
        void tooFew() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertFixtureFrames(CHROME, "clip", CLIP,
                    received(0, 0, 1), 0, 3));
        }
    }

    @Nested
    @DisplayName("frames Parley received from the browser")
    class SameFrames {
        @Test
        @DisplayName("pass for a run of the sent frames up to the last one, whatever the RTP timestamp offset")
        void run() {
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "clip", received(0, 0, 1, 2, 3, 4),
                    received(123_456, 2, 3, 4), 3, 0));
        }

        @Test
        @DisplayName("pass when the browser's record begins after Parley's first frames")
        void lateRecord() {
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "clip", received(0, 2, 3, 4),
                    received(77, 0, 1, 2, 3, 4), 3, 0));
        }

        @Test
        @DisplayName("fail when the two lists share no frame")
        void disjoint() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1), received(0, 3, 4), 2, 0));
        }

        @Test
        @DisplayName("fail when the last frames the browser sent never arrived")
        void lostTail() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 1, 2, 3), 3, 0));
        }

        @Test
        @DisplayName("pass when no more frames are missing than Parley discarded, and fail with one more")
        void discarded() {
            assertDoesNotThrow(() -> BrowserChecks.assertSameFrames(CHROME, "clip", received(0, 0, 1, 2, 3, 4),
                    received(0, 0, 2, 4), 3, 2));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 0, 2, 4), 3, 1));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 0, 1, 2), 3, 1));
        }

        @Test
        @DisplayName("fail when a frame in the middle is missing")
        void lostMiddle() {
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1, 2, 3, 4), received(0, 1, 3, 4), 3, 0));
        }

        @Test
        @DisplayName("fail when Parley flags a frame differently from the browser")
        void keyFlag() {
            var entries = new ArrayList<>(received(0, 0, 1));
            var key = entries.getFirst();
            entries.set(0, new BrowserChecks.FrameEntry(key.hash(), key.timestamp(), "delta", key.length()));
            assertThrows(AssertionError.class, () -> BrowserChecks.assertSameFrames(CHROME, "clip",
                    received(0, 0, 1), entries, 2, 0));
        }
    }

    @Test
    @DisplayName("parses the page's frame log, an absent RTP timestamp included")
    void parseLog() {
        assertEquals(List.of(new BrowserChecks.FrameEntry("00ff", OptionalLong.of(4294967295L), "key", 12),
                        new BrowserChecks.FrameEntry("0aff", OptionalLong.empty(), "audio", 3)),
                BrowserChecks.FrameEntry.parse("00ff 4294967295 key 12\n0aff <absent> audio 3\n"));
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
