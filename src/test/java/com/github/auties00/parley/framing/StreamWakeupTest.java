package com.github.auties00.parley.framing;

import com.github.auties00.parley.net.NetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the threads of a TCP link under a virtual-thread factory: on Windows two virtual threads parked on one
/// socket, the link's reader and its [FrameWriter], can lose a wakeup and stall the link for good, so the writer runs
/// on a platform thread there.
@DisplayName("FrameWriter threads on a TCP link")
@Timeout(150)
class StreamWakeupTest {
    @Test
    @DisplayName("always reads the peer's end of the stream while both ends read and write through FrameWriters on virtual threads")
    void endOfStreamAlwaysArrives() throws Exception {
        // fresh JVMs on the class path, four at once: with a virtual writer a plain JVM on Windows lost the end of the
        // stream in about 1 run in 100 this way, while a JVM warmed up by the test runner and alone on the host rarely
        // does
        var classes = Path.of(NetworkStack.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var tests = Path.of(StreamWakeupProbe.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var processes = new ArrayList<Process>();
        for (var lane = 0; lane < 4; lane++) {
            processes.add(new ProcessBuilder(java, "-cp", classes + File.pathSeparator + tests,
                    StreamWakeupProbe.class.getName(), "250").redirectErrorStream(true).start());
        }
        var outputs = new ArrayList<String>();
        for (var process : processes) {
            outputs.add(new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
        }
        for (var index = 0; index < processes.size(); index++) {
            var output = outputs.get(index);
            assertTrue(processes.get(index).waitFor(120, TimeUnit.SECONDS), output);
            assertEquals(0, processes.get(index).exitValue(), output);
            assertTrue(output.contains("lost 0 of 250"), output);
        }
    }

    @Test
    @DisplayName("replaces a virtual writer thread with a platform one keeping its name and handler, only when asked")
    void writerThread() {
        Thread.UncaughtExceptionHandler handler = (_, _) -> { };
        Runnable body = () -> { };
        var virtual = Thread.ofVirtual().name("link-writer").uncaughtExceptionHandler(handler).unstarted(body);
        var replaced = FrameWriter.writerThread(virtual, body, true);
        assertFalse(replaced.isVirtual());
        assertTrue(replaced.isDaemon());
        assertEquals("link-writer", replaced.getName());
        assertSame(handler, replaced.getUncaughtExceptionHandler());
        assertSame(virtual, FrameWriter.writerThread(virtual, body, false));
        var platform = Thread.ofPlatform().unstarted(body);
        assertSame(platform, FrameWriter.writerThread(platform, body, true));
    }
}
