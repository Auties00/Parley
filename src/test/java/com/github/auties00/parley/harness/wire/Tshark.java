package com.github.auties00.parley.harness.wire;

import org.opentest4j.TestAbortedException;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/// Wireshark's command-line dissector, the second implementation the wire tap reads captures with: its STUN, SCTP and
/// DCEP dissectors were written apart from Parley, so a field they read that differs from the intent is a fault of
/// what Parley wrote, or of the dissector, never an agreement of Parley with itself.
///
/// The version is pinned per platform in `tools/testdata/oracles.tsv`; [#require()] finds the program (the system
/// property `parley.wire.tshark`, the environment variable `PARLEY_TSHARK`, the `PATH`, then the table's path) and
/// checks that it reports the pinned version. A missing program or another version skips the test with the reason,
/// or fails it when `-Dparley.wire.required=true`, which CI sets where it installs the pinned package.
public final class Tshark {
    /// The system property that turns a missing or unpinned tshark into a failure.
    public static final String REQUIRED_PROPERTY = "parley.wire.required";

    /// The table of pinned tools, relative to the project directory.
    static final Path ORACLES = Path.of("tools", "testdata", "oracles.tsv");

    private static final Pattern VERSION = Pattern.compile("TShark \\(Wireshark\\) (\\d+\\.\\d+\\.\\d+)");

    private static volatile Tshark found;

    private final Path executable;
    private final String version;

    private Tshark(Path executable, String version) {
        this.executable = executable;
        this.version = version;
    }

    /// {@return the pinned tshark of this platform, skipping the calling test (or failing it when tshark is required)
    /// when it is missing or reports another version}
    public static Tshark require() {
        var tshark = found;
        if (tshark != null) {
            return tshark;
        }
        var platform = platform();
        var pinned = pinned(platform);
        if (pinned.isEmpty()) {
            unavailable("tools/testdata/oracles.tsv pins no tshark for " + platform);
        }
        var executable = locate(pinned.get()[6]);
        if (executable.isEmpty()) {
            unavailable("tshark " + pinned.get()[2] + " is not installed: set -Dparley.wire.tshark or PARLEY_TSHARK, "
                    + "or put it on the PATH (" + pinned.get()[4] + ")");
        }
        var reported = reportedVersion(executable.get());
        if (!reported.equals(pinned.get()[2])) {
            unavailable(executable.get() + " reports tshark " + reported + ", not the " + pinned.get()[2]
                    + " tools/testdata/oracles.tsv pins for " + platform);
        }
        return found = new Tshark(executable.get(), reported);
    }

    /// {@return the version the program reports}
    public String version() {
        return version;
    }

    /// {@return the frames of a capture as tshark dissects them: per frame, its layers in order, repeated names kept}
    ///
    /// @param pcap    the capture
    /// @param options more tshark options, such as `-d udp.port==9000,stun`
    /// @throws IOException if tshark fails or writes something that is not JSON
    public List<JsonTree.Members> dissect(Path pcap, List<String> options) throws IOException, InterruptedException {
        var command = new ArrayList<String>();
        command.add(executable.toString());
        // no name resolution, absolute TSNs
        command.addAll(List.of("-n", "-o", "sctp.relative_tsns:FALSE", "-r", pcap.toString(),
                "-T", "json"));
        command.addAll(options);
        var output = Files.createTempFile("parley-tshark", ".json");
        var errors = Files.createTempFile("parley-tshark", ".err");
        try {
            var process = new ProcessBuilder(command).redirectOutput(output.toFile()).redirectError(errors.toFile())
                    .start();
            if (!process.waitFor(2, TimeUnit.MINUTES)) {
                process.destroyForcibly().waitFor();
                throw new IOException("tshark did not finish within two minutes on " + pcap);
            }
            var stderr = Files.readString(errors, StandardCharsets.UTF_8).strip();
            if (process.exitValue() != 0) {
                throw new IOException("tshark failed on " + pcap + " with " + process.exitValue() + ": " + stderr);
            }
            var json = Files.readString(output, StandardCharsets.UTF_8).strip();
            if (json.isEmpty()) {
                return List.of();
            }
            var frames = new ArrayList<JsonTree.Members>();
            for (var packet : (List<?>) JsonTree.parse(json)) {
                var source = (JsonTree.Members) ((JsonTree.Members) packet).first("_source");
                frames.add((JsonTree.Members) source.first("layers"));
            }
            return frames;
        } finally {
            Files.deleteIfExists(output);
            Files.deleteIfExists(errors);
        }
    }

    private static void unavailable(String reason) {
        if (Boolean.getBoolean(REQUIRED_PROPERTY)) {
            throw new AssertionError(reason + " (-D" + REQUIRED_PROPERTY + "=true)");
        }
        throw new TestAbortedException("oracle:tshark " + reason);
    }

    /// {@return the platform name of `tools/testdata/oracles.tsv`}
    static String platform() {
        var name = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        return name.contains("win") ? "windows" : name.contains("mac") ? "macos" : "linux";
    }

    /// {@return the row of tshark for a platform, its columns split}
    static Optional<String[]> pinned(String platform) {
        try {
            for (var line : Files.readAllLines(ORACLES, StandardCharsets.UTF_8)) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var columns = line.split("\t", -1);
                if (columns.length != 8) {
                    throw new IllegalStateException(ORACLES + ": a row has 8 columns: " + line);
                }
                if (columns[0].equals(platform) && columns[1].equals("tshark")) {
                    return Optional.of(columns);
                }
            }
            return Optional.empty();
        } catch (IOException exception) {
            throw new IllegalStateException("cannot read " + ORACLES, exception);
        }
    }

    private static Optional<Path> locate(String tablePath) {
        var configured = Optional.ofNullable(System.getProperty("parley.wire.tshark")).filter(v -> !v.isBlank())
                .or(() -> Optional.ofNullable(System.getenv("PARLEY_TSHARK")).filter(v -> !v.isBlank()));
        if (configured.isPresent()) {
            var path = Path.of(configured.get().strip());
            return Files.isRegularFile(path) ? Optional.of(path) : Optional.empty();
        }
        var path = System.getenv("PATH");
        if (path != null) {
            for (var entry : path.split(File.pathSeparator)) {
                for (var name : List.of("tshark", "tshark.exe")) {
                    try {
                        var candidate = Path.of(entry, name);
                        if (Files.isRegularFile(candidate)) {
                            return Optional.of(candidate);
                        }
                    } catch (RuntimeException malformed) {
                        // a malformed PATH entry names no program
                    }
                }
            }
        }
        if (!tablePath.equals("-") && Files.isRegularFile(Path.of(tablePath))) {
            return Optional.of(Path.of(tablePath));
        }
        return Optional.empty();
    }

    private static String reportedVersion(Path executable) {
        try {
            var process = new ProcessBuilder(executable.toString(), "--version").redirectErrorStream(true).start();
            var text = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            process.waitFor(30, TimeUnit.SECONDS);
            var matcher = VERSION.matcher(text);
            return matcher.find() ? matcher.group(1) : "(unreadable: " + text.lines().findFirst().orElse("") + ")";
        } catch (IOException | InterruptedException exception) {
            if (exception instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return "(not run: " + exception + ")";
        }
    }
}
