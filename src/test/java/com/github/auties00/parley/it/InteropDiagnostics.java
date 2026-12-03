package com.github.auties00.parley.it;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

/// The dump an interop test writes when it fails, so a failure that happens once in many runs can be read
/// afterwards: a thread dump of the test JVM, Parley's statistics, data channels, events and descriptions, and the
/// page's log, last report and browser log.
///
/// Both files go to `java.io.tmpdir` and are named after the browser and the test; the failure message names them.
final class InteropDiagnostics {
    private InteropDiagnostics() {
    }

    /// Writes the dump of a failed test and returns a one-line summary naming the files.
    ///
    /// @param test   the name of the test, for the file names
    /// @param page   the page, or `null` when the browser never started
    /// @param parley the Parley side, or `null` when it was never created
    static String dump(String test, BrowserPage page, ParleyPeer parley) {
        var stamp = test.replaceAll("[^A-Za-z0-9_-]+", "_") + "-" + System.nanoTime();
        var directory = Path.of(System.getProperty("java.io.tmpdir"));
        var threads = directory.resolve("interop-threads-" + stamp + ".txt");
        var report = directory.resolve("interop-" + stamp + ".txt");
        try {
            var jcmd = Path.of(System.getProperty("java.home"), "bin", "jcmd").toString();
            new ProcessBuilder(jcmd, Long.toString(ProcessHandle.current().pid()), "Thread.dump_to_file",
                    threads.toString())
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start()
                    .waitFor(30, TimeUnit.SECONDS);
        } catch (IOException exception) {
            threads = Path.of("(no thread dump: " + exception + ")");
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
        var text = new StringBuilder("test ").append(test).append('\n');
        text.append("threads ").append(threads).append('\n');
        text.append("== Parley ==\n").append(parley == null ? "none\n" : parley.describe());
        text.append("== page ==\n").append(page == null ? "none" : page.diagnostics()).append('\n');
        try {
            Files.writeString(report, text);
        } catch (IOException exception) {
            return "diagnostics could not be written (" + exception + "):\n" + text;
        }
        return "diagnostics in " + report + ", threads in " + threads;
    }
}
