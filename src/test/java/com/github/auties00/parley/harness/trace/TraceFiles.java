package com.github.auties00.parley.harness.trace;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;

/// The files of traces: the failing traces a run writes, and the saved traces every build replays.
///
/// A failing trace is written as `<dir>/<subject>/<check>-<hash>.trace`, the scenario's text
/// ([Scenario#toText(TraceSubject)]) after comment lines that name the failure and the command that replays it, with
/// its log beside it as `.log`. `<dir>` is `parley.trace.dir`, `target/trace` by default. Saving one for every build is
/// copying the `.trace` file to `src/test/resources/trace-regressions/<subject>/`, where [TraceReplays] finds it.
public final class TraceFiles {
    /// The directory of the saved traces, relative to the project directory.
    public static final Path SAVED = Path.of("src", "test", "resources", "trace-regressions");

    /// The system property that names one trace file to replay ([TraceReplays]).
    public static final String REPLAY_PROPERTY = "parley.trace.replay";

    private TraceFiles() {
        throw new AssertionError("TraceFiles cannot be instantiated");
    }

    /// {@return the directory failing traces are written to}
    public static Path directory() {
        return Path.of(System.getProperty("parley.trace.dir", "target/trace"));
    }

    /// Writes a failing trace and its log.
    ///
    /// @param subject  the subject
    /// @param scenario the scenario
    /// @param failure  how it fails
    /// @param log      the log of the run that failed, or `null` for none
    /// @param notes    lines to add as comments, such as how the scenario was shrunk
    /// @return the trace file
    /// @throws IOException if a file cannot be written
    public static Path write(TraceSubject subject, Scenario scenario, TraceFailure failure, TraceLog log,
                             List<String> notes) throws IOException {
        var text = scenario.toText(subject);
        var hash = HexFormat.of().formatHex(sha256(text)).substring(0, 12);
        var directory = directory().resolve(subject.name());
        Files.createDirectories(directory);
        var file = directory.resolve(safe(failure.check()) + "-" + hash + ".trace");
        var header = new StringBuilder();
        header.append("# fails ").append(oneLine(failure.toString())).append('\n');
        for (var note : notes) {
            header.append("# ").append(oneLine(note)).append('\n');
        }
        header.append("# replay: mvn test -Dtest=TraceReplayTest -D").append(REPLAY_PROPERTY).append('=')
                .append(file.toAbsolutePath().toString().replace('\\', '/')).append('\n');
        header.append("# save for every build: copy to ").append(SAVED.resolve(subject.name()).toString()
                .replace('\\', '/')).append('/').append('\n');
        Files.writeString(file, header + text, StandardCharsets.UTF_8);
        if (log != null) {
            Files.writeString(directory.resolve(file.getFileName().toString().replace(".trace", ".log")),
                    log.toString(), StandardCharsets.UTF_8);
        }
        return file;
    }

    /// {@return the saved traces of a subject, by name}
    ///
    /// @param subject the subject
    /// @throws IOException if the directory cannot be listed
    public static List<Path> saved(TraceSubject subject) throws IOException {
        var directory = SAVED.resolve(subject.name());
        if (!Files.isDirectory(directory)) {
            return List.of();
        }
        try (var files = Files.list(directory)) {
            return files.filter(file -> file.toString().endsWith(".trace")).sorted().toList();
        }
    }

    /// {@return the subject a trace file names on its first line that is not a comment}
    ///
    /// @param text the file's text
    /// @throws IllegalArgumentException if the file names none
    public static String subjectName(String text) {
        for (var line : text.lines().map(String::strip).toList()) {
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            var parts = line.split("\\s+");
            if (parts.length == 2 && parts[0].equals(Scenario.HEAD)) {
                return parts[1];
            }
            break;
        }
        throw new IllegalArgumentException("not a trace file: it starts with \"" + Scenario.HEAD + " <subject>\"");
    }

    private static String oneLine(String text) {
        return text.replace('\r', ' ').replace('\n', ' ');
    }

    private static String safe(String check) {
        return check.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static byte[] sha256(String text) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new AssertionError(exception);
        }
    }
}
