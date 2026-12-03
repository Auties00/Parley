package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Regenerates the interop fixtures with WebCodecs in Chrome, writing them to the directory the system property
/// `parley.fixtures` names (normally `src/test/resources/com/github/auties00/parley/it`); skipped unless both that
/// property and a Chrome are configured. The committed fixtures came from Chrome for Testing 158.
@Tag("fixtures")
@DisplayName("interop fixtures")
class FixtureGenerationTest {
    /// The largest NAL unit Parley sends whole in packetization mode 0: a 1200-byte packet less the RTP header and
    /// the header extensions a video stream carries.
    private static final int MAX_SINGLE_NAL = 1000;

    @Test
    @DisplayName("records VP8, H.264, VP9, AV1 and Opus clips")
    void generate() throws Exception {
        var output = Optional.ofNullable(System.getProperty("parley.fixtures")).filter(value -> !value.isBlank())
                .map(Path::of);
        var chrome = new Browser.Chrome();
        var executable = chrome.executable();
        assumeTrue(output.isPresent() && executable.isPresent(), "set parley.fixtures and a Chrome");
        try (var server = SignalingServer.start(BrowserPage.resource("generate-fixtures.html"));
             var _ = chrome.launch(executable.get(), server.url(), Browser.LaunchOptions.DEFAULT)) {
            var done = server.await("done", Duration.ofSeconds(60)).orElseThrow(() -> new AssertionError(
                    "the page never finished; log " + server.logs()));
            assertEquals("ok", done);
            var largest = Integer.parseInt(server.await("fixture/h264-largest-nal", Duration.ZERO).orElseThrow());
            assertTrue(largest <= MAX_SINGLE_NAL, "an H.264 NAL unit of " + largest
                    + " bytes does not fit a single NAL unit packet");
            Files.createDirectories(output.get());
            for (var name : List.of("vp8", "h264", "vp9", "av1", "opus")) {
                var bytes = server.awaitBytes("fixture/" + name, Duration.ZERO).orElseThrow();
                Files.write(output.get().resolve(name + ".bin"), bytes);
            }
        }
    }
}
