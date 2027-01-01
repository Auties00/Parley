package com.github.auties00.parley.stacks;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/// A driver process of another stack (`tools/stacks/<stack>/`), run as a black box over the line protocol of
/// `tools/stacks/README.md`: each line is a verb and `key=value` fields, text values Base64 (standard alphabet, padded),
/// absent numbers `-`.
///
/// The driver's standard output is read on a thread of its own into the list of [Event]s; its standard error goes to
/// a log under `target/stacks/`, which a failing assertion names. Every line the driver wrote and every command it was
/// sent is kept beside that log, in `<log>.events`, each with the milliseconds since the driver started and `<` for a
/// line read or `>` for a command, so a failure in CI can be read from what the stack reported. [#close()] asks the
/// driver to quit and destroys it if it has not exited a few seconds later.
final class StackDriver implements AutoCloseable {
    /// How long a step waits for the driver's answer or event.
    static final Duration TIMEOUT = Duration.ofSeconds(30);

    /// One line the driver wrote.
    ///
    /// @param verb   the first word
    /// @param fields the `key=value` words, in order
    /// @param nanos  the [System#nanoTime()] at which the line was read
    record Event(String verb, Map<String, String> fields, long nanos) {
        /// {@return the raw value of a field, or empty when the line has none}
        Optional<String> raw(String key) {
            return Optional.ofNullable(fields.get(key));
        }

        /// {@return the raw value of a field}
        ///
        /// @throws AssertionError if the line has no such field
        String get(String key) {
            var value = fields.get(key);
            if (value == null) {
                throw new AssertionError("the driver's " + verb + " line has no field " + key + ": " + fields);
            }
            return value;
        }

        /// {@return a text field, decoded from Base64 as UTF-8}
        String text(String key) {
            return new String(bytes(key), StandardCharsets.UTF_8);
        }

        /// {@return a binary field, decoded from Base64}
        byte[] bytes(String key) {
            return Base64.getDecoder().decode(get(key));
        }

        /// {@return a numeric field, or empty for `-`}
        Optional<Integer> number(String key) {
            var value = get(key);
            return value.equals("-") ? Optional.empty() : Optional.of(Integer.parseInt(value));
        }

        /// {@return a `0`/`1` field}
        boolean flag(String key) {
            return switch (get(key)) {
                case "1" -> true;
                case "0" -> false;
                default -> throw new AssertionError("field " + key + " is not 0 or 1: " + fields);
            };
        }
    }

    private final String stack;
    private final Process process;
    private final BufferedWriter input;
    private final Path log;
    private final Path transcript;
    private final BufferedWriter transcriptWriter;
    private final long startNanos = System.nanoTime();
    private final List<Event> events = new ArrayList<>();
    private final Object monitor = new Object();
    private Event ready;
    private boolean ended;

    private StackDriver(String stack, Process process, Path log, Path transcript) throws IOException {
        this.stack = stack;
        this.process = process;
        this.log = log;
        this.transcript = transcript;
        this.transcriptWriter = Files.newBufferedWriter(transcript, StandardCharsets.UTF_8);
        this.input = new BufferedWriter(new OutputStreamWriter(process.getOutputStream(), StandardCharsets.UTF_8));
        Thread.ofPlatform().daemon(true).name("stack-" + stack + "-out").start(this::read);
    }

    /// Starts the stack's driver and checks the versions its `ready` line reports against the pins.
    ///
    /// @param stack     the stack, whose executable [Stack#require()] finds (skipping the test when it is missing)
    /// @param name      the name of the run, which names its log
    /// @param arguments the driver's arguments
    /// @return the running driver
    static StackDriver start(Stack stack, String name, List<String> arguments) throws IOException {
        var command = new ArrayList<String>();
        command.add(stack.require().toString());
        command.addAll(arguments);
        var driver = launch(stack.name().toLowerCase(Locale.ROOT), name, command);
        try {
            var reported = new LinkedHashMap<String, String>();
            for (var field : stack.versionFields().keySet()) {
                reported.put(field, driver.ready.raw(field).orElse(null));
            }
            stack.checkVersions(reported);
        } catch (Throwable failure) {
            driver.close();
            throw failure;
        }
        return driver;
    }

    /// Starts a driver from its whole command line and waits for its `ready` line, checking no version.
    ///
    /// @param stack   the stack's name, which names the log and the failure messages
    /// @param name    the name of the run, which names its log
    /// @param command the executable and its arguments
    /// @return the running driver
    static StackDriver launch(String stack, String name, List<String> command) throws IOException {
        var directory = Path.of("target", "stacks");
        Files.createDirectories(directory);
        var log = directory.resolve(stack + "-" + name.replaceAll("[^A-Za-z0-9._-]", "_") + ".log");
        var transcript = log.resolveSibling(log.getFileName() + ".events");
        var process = new ProcessBuilder(command).redirectError(log.toFile()).start();
        StackDriver driver;
        try {
            driver = new StackDriver(stack, process, log, transcript);
        } catch (IOException | RuntimeException failure) {
            process.destroyForcibly();
            throw failure;
        }
        try {
            driver.ready = driver.awaitAny("ready", event -> true, TIMEOUT);
        } catch (Throwable failure) {
            driver.close();
            throw failure;
        }
        return driver;
    }

    /// {@return the driver's `ready` line}
    Event ready() {
        return ready;
    }

    /// {@return the log of the driver's standard error}
    Path log() {
        return log;
    }

    /// {@return the transcript of every line the driver wrote and every command it was sent}
    Path transcript() {
        return transcript;
    }

    /// Appends one line to the transcript; a transcript that cannot be written loses the line, never the case.
    private void transcribe(char direction, String line) {
        synchronized (transcriptWriter) {
            try {
                var millis = (System.nanoTime() - startNanos) / 1_000_000;
                transcriptWriter.write("+" + millis + " " + direction + " " + line);
                transcriptWriter.newLine();
                transcriptWriter.flush();
            } catch (IOException closed) {
                // the driver was closed; nothing more is recorded
            }
        }
    }

    private void read() {
        try (var reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                transcribe('<', line.strip());
                var words = line.strip().split(" ");
                var fields = new LinkedHashMap<String, String>();
                for (var index = 1; index < words.length; index++) {
                    var separator = words[index].indexOf('=');
                    if (separator > 0) {
                        fields.put(words[index].substring(0, separator), words[index].substring(separator + 1));
                    }
                }
                var event = new Event(words[0], Map.copyOf(fields), System.nanoTime());
                synchronized (monitor) {
                    events.add(event);
                    monitor.notifyAll();
                }
            }
        } catch (IOException exception) {
            // the driver ended
        } finally {
            synchronized (monitor) {
                ended = true;
                monitor.notifyAll();
            }
        }
    }

    /// Sends one command line.
    ///
    /// @param verb   the command
    /// @param fields the fields, as key, value pairs; values are written as given
    void send(String verb, String... fields) throws IOException {
        var line = new StringBuilder(verb);
        for (var index = 0; index + 1 < fields.length; index += 2) {
            line.append(' ').append(fields[index]).append('=').append(fields[index + 1]);
        }
        transcribe('>', line.toString());
        synchronized (input) {
            input.write(line.append('\n').toString());
            input.flush();
        }
    }

    /// Sends a command and waits for its answer, the first later line of `answer`, or fails with the driver's error.
    ///
    /// @return the answer
    Event call(String answer, String verb, String... fields) throws IOException {
        var start = System.nanoTime();
        send(verb, fields);
        return awaitAfter(start, answer, event -> true, TIMEOUT);
    }

    /// {@return the first line of `verb` matching `predicate`, waiting up to `timeout`}
    ///
    /// @throws AssertionError if none arrives in time, the driver ends first, or it reports an error first
    Event awaitAny(String verb, Predicate<Event> predicate, Duration timeout) {
        return awaitAfter(Long.MIN_VALUE, verb, predicate, timeout);
    }

    /// {@return the first line of `verb` matching `predicate` read after `start`, waiting up to `timeout`}
    private Event awaitAfter(long start, String verb, Predicate<Event> predicate, Duration timeout) {
        var deadline = System.nanoTime() + timeout.toNanos();
        synchronized (monitor) {
            while (true) {
                for (var event : events) {
                    if (start != Long.MIN_VALUE && event.nanos() - start < 0) {
                        continue;
                    }
                    if (event.verb().equals("error") && !verb.equals("error")) {
                        throw new AssertionError(stack + " reported an error while " + verb + " was awaited: "
                                + event.text("message") + " (log " + log + ")");
                    }
                    if (event.verb().equals(verb) && predicate.test(event)) {
                        return event;
                    }
                }
                var left = deadline - System.nanoTime();
                if (ended) {
                    throw new AssertionError(stack + " ended before " + verb + " (exit " + exitCode() + ", log " + log
                            + ")");
                }
                if (left <= 0) {
                    throw new AssertionError(stack + " wrote no " + verb + " within " + timeout + " (log " + log
                            + "); lines " + summary());
                }
                try {
                    monitor.wait(Math.max(1, TimeUnit.NANOSECONDS.toMillis(left)));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError("interrupted while waiting for " + verb, interrupted);
                }
            }
        }
    }

    /// {@return the lines of `verb` matching `predicate` once there are at least `count`, waiting up to `timeout`; the
    /// list may hold more}
    ///
    /// @throws AssertionError if fewer arrive in time, the driver ends first, or it reports an error
    List<Event> awaitCount(String verb, Predicate<Event> predicate, int count, Duration timeout) {
        var deadline = System.nanoTime() + timeout.toNanos();
        synchronized (monitor) {
            while (true) {
                var matching = new ArrayList<Event>();
                for (var event : events) {
                    if (event.verb().equals("error")) {
                        throw new AssertionError(stack + " reported an error while " + count + " " + verb
                                + " lines were awaited: " + event.text("message") + " (log " + log + ")");
                    }
                    if (event.verb().equals(verb) && predicate.test(event)) {
                        matching.add(event);
                    }
                }
                if (matching.size() >= count) {
                    return matching;
                }
                var left = deadline - System.nanoTime();
                if (ended || left <= 0) {
                    throw new AssertionError(stack + " wrote " + matching.size() + " of " + count + " " + verb
                            + " lines " + (ended ? "before it ended" : "within " + timeout) + " (log " + log + ")");
                }
                try {
                    monitor.wait(Math.max(1, TimeUnit.NANOSECONDS.toMillis(left)));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError("interrupted while waiting for " + verb, interrupted);
                }
            }
        }
    }

    /// {@return whether a line of `verb` matching `predicate` was written so far}
    boolean saw(String verb, Predicate<Event> predicate) {
        synchronized (monitor) {
            return events.stream().anyMatch(event -> event.verb().equals(verb) && predicate.test(event));
        }
    }

    /// {@return every line of `verb` matching `predicate` written so far, in order}
    List<Event> lines(String verb, Predicate<Event> predicate) {
        synchronized (monitor) {
            return events.stream().filter(event -> event.verb().equals(verb) && predicate.test(event)).toList();
        }
    }

    /// {@return the verbs of the lines written so far, for a failure message}
    private String summary() {
        var verbs = new ArrayList<String>();
        for (var event : events) {
            verbs.add(event.verb() + (event.fields().containsKey("pc") ? "=" + event.fields().get("pc") : ""));
        }
        return verbs.size() > 60 ? verbs.subList(verbs.size() - 60, verbs.size()) + " (last 60)" : verbs.toString();
    }

    private String exitCode() {
        return process.isAlive() ? "running" : String.valueOf(process.exitValue());
    }

    /// {@return text as a protocol field: UTF-8, Base64}
    static String text(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    /// {@return bytes as a protocol field}
    static String bytes(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }

    /// {@return a number as a protocol field, `-` for empty}
    static String number(Optional<? extends Number> value) {
        return value.map(String::valueOf).orElse("-");
    }

    /// Asks the driver to quit and destroys it if it has not exited within five seconds.
    @Override
    public void close() {
        try {
            send("quit");
            input.close();
        } catch (IOException exception) {
            // already gone
        }
        try {
            if (!process.waitFor(5, TimeUnit.SECONDS)) {
                process.destroyForcibly().waitFor(5, TimeUnit.SECONDS);
            }
        } catch (InterruptedException interrupted) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
        synchronized (transcriptWriter) {
            try {
                transcriptWriter.close();
            } catch (IOException ignored) {
                // nothing more to record
            }
        }
    }
}
