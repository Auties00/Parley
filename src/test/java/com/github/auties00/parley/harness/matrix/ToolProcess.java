package com.github.auties00.parley.harness.matrix;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

/// A running command-line peer: its standard output and error go to a log file the test reads while it runs, and its
/// standard input is a pipe the test writes lines to. Closing it destroys the process and waits for it, so no peer
/// outlives its case.
final class ToolProcess implements AutoCloseable {
    private final Process process;
    private final Path log;
    private final OutputStream stdin;
    private volatile Thread feeder;

    private ToolProcess(Process process, Path log) {
        this.process = process;
        this.log = log;
        this.stdin = process.getOutputStream();
    }

    /// Starts `executable` with `arguments`, its output going to `log`.
    static ToolProcess start(Path executable, List<String> arguments, Path log) throws IOException {
        var command = new ArrayList<String>();
        command.add(executable.toString());
        command.addAll(arguments);
        Files.writeString(log, "$ " + String.join(" ", command) + "\n", StandardCharsets.UTF_8);
        var builder = new ProcessBuilder(command).redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(log.toFile()));
        // MSYS2 programs would rewrite arguments that look like paths
        builder.environment().put("MSYS2_ARG_CONV_EXCL", "*");
        return new ToolProcess(builder.start(), log);
    }

    /// Writes a line to the program's standard input.
    synchronized void writeLine(String line) throws IOException {
        stdin.write((line + "\n").getBytes(StandardCharsets.UTF_8));
        stdin.flush();
    }

    /// Writes `line` with a counter every `period` until the process ends or [#stopFeeding()] is called: some
    /// programs serve their socket only between two reads of their standard input.
    void feed(String line, Duration period) {
        feeder = Thread.ofVirtual().name("matrix-feeder").start(() -> {
            var count = 0;
            while (process.isAlive() && !Thread.currentThread().isInterrupted()) {
                try {
                    writeLine(line + " " + count++);
                    Thread.sleep(period);
                } catch (IOException | InterruptedException stopped) {
                    return;
                }
            }
        });
    }

    /// Stops the lines [#feed] writes.
    void stopFeeding() throws InterruptedException {
        var current = feeder;
        if (current != null) {
            current.interrupt();
            current.join();
        }
    }

    /// {@return the program's output so far}
    String output() throws IOException {
        return Files.readString(log, StandardCharsets.UTF_8);
    }

    /// {@return whether the output satisfied `condition` within `timeout`}
    boolean await(Predicate<String> condition, Duration timeout) throws IOException, InterruptedException {
        var deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            if (condition.test(output())) {
                return true;
            }
            if (System.nanoTime() > deadline) {
                return false;
            }
            Thread.sleep(20);
        }
    }

    /// Deletes a directory a case wrote its files into, with everything in it.
    static void deleteTree(Path directory) throws IOException {
        if (!Files.exists(directory)) {
            return;
        }
        try (var paths = Files.walk(directory)) {
            for (var path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    /// {@return whether the process is running}
    boolean alive() {
        return process.isAlive();
    }

    @Override
    public void close() {
        var interrupted = false;
        try {
            stopFeeding();
        } catch (InterruptedException exception) {
            interrupted = true;
        }
        process.destroy();
        try {
            if (!process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly().waitFor();
            }
        } catch (InterruptedException exception) {
            process.destroyForcibly();
            interrupted = true;
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
