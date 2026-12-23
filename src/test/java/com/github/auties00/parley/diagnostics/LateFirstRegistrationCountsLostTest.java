package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.jfr.Diagnostics;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The periodic events promise to count, in a recording's first period, what happened since the recording started.
/// The first source a process registers installs the periodic hook and the recorder listener; when a recording is
/// already running then (an application started with `-XX:StartFlightRecording` creating its first transport), the
/// hook's first run sees no recording it knew of, takes the running one for a recording that just started, and
/// rebaselines: everything the source counted between its registration and that run, up to a whole period, is
/// discarded although the recording was running all along. It needs a JVM whose periodic hook is not installed yet,
/// so the scenario runs in a fresh one.
@DisplayName("Periodic diagnostics registered during a running recording")
@Timeout(120)
class LateFirstRegistrationCountsLostTest {
    @Test
    @DisplayName("reports what the first source counted before the hook's first run")
    void firstPeriodCounted() throws Exception {
        var classes = Path.of(Diagnostics.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var tests = Path.of(LateFirstRegistrationProbe.class.getProtectionDomain().getCodeSource().getLocation()
                .toURI());
        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var process = new ProcessBuilder(java, "-cp", classes + File.pathSeparator + tests,
                LateFirstRegistrationProbe.class.getName()).redirectErrorStream(true).start();
        var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS), output);
        assertEquals(0, process.exitValue(), output);
        assertTrue(output.contains("reported 5 of 5"), output);
    }
}
