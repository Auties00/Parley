package com.github.auties00.parley.harness.matrix;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/// A command-line program the matrix uses as a second implementation, found and held to the version
/// `tools/oracles/oracles.tsv` pins.
///
/// A program is found through the system property `parley.test.<name>`, then the environment variable
/// `PARLEY_TEST_<NAME>`, then the `PATH`. A missing program, or one of another version than the pin, skips the case
/// that needs it, with the reason, on a developer machine; a run with `parley.interop.required` (or
/// `PARLEY_INTEROP_REQUIRED`) set to `true`, as the CI job of the matrix sets it, fails instead.
enum Oracle {
    /// OpenSSL's `openssl` (`s_server`, `s_client`).
    OPENSSL("openssl", List.of("version"), Pattern.compile("^OpenSSL (\\S+)")),
    /// GnuTLS's `gnutls-cli`.
    GNUTLS_CLI("gnutls-cli", List.of("--version"), Pattern.compile("^gnutls-cli (\\S+)")),
    /// GnuTLS's `gnutls-serv`.
    GNUTLS_SERV("gnutls-serv", List.of("--version"), Pattern.compile("^gnutls-serv (\\S+)")),
    /// FFmpeg's `ffmpeg`.
    FFMPEG("ffmpeg", List.of("-hide_banner", "-version"), Pattern.compile("^ffmpeg version n?(\\S+)"));

    /// The pins file, relative to the project directory surefire runs in.
    static final Path PINS = Path.of("tools", "oracles", "oracles.tsv");

    final String name;
    private final List<String> versionArguments;
    private final Pattern versionPattern;

    /// The located program, once looked for.
    private volatile Optional<Path> located;

    /// The version the program reports, once asked.
    private volatile String reported;

    Oracle(String name, List<String> versionArguments, Pattern versionPattern) {
        this.name = name;
        this.versionArguments = versionArguments;
        this.versionPattern = versionPattern;
    }

    /// {@return whether this run fails, rather than skips, a case whose program is missing or of another version}
    static boolean required() {
        return Optional.ofNullable(System.getProperty("parley.interop.required"))
                .or(() -> Optional.ofNullable(System.getenv("PARLEY_INTEROP_REQUIRED")))
                .map(value -> value.strip().toLowerCase(Locale.ROOT))
                .filter("true"::equals)
                .isPresent();
    }

    /// Skips the case unless `condition` holds, or fails it in a required run.
    static void require(boolean condition, String reason) {
        if (required()) {
            Assertions.assertTrue(condition, reason + " (parley.interop.required is set, so this fails)");
        } else {
            Assumptions.assumeTrue(condition, reason);
        }
    }

    /// {@return the pinned version of every program, read from [#PINS]}
    static Map<String, String> pins() {
        try {
            var pins = new HashMap<String, String>();
            for (var line : Files.readAllLines(PINS, StandardCharsets.UTF_8)) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var columns = line.split("\t");
                for (var provided : columns[4].split(",")) {
                    if (provided.isBlank() || provided.strip().equals("-")) {
                        continue;
                    }
                    pins.put(provided.strip(), columns[1].strip());
                }
            }
            return pins;
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot read " + PINS.toAbsolutePath(), exception);
        }
    }

    /// {@return the program, after checking it exists and reports the pinned version; skips the case, or fails a
    /// required run, otherwise}
    Path require() {
        var executable = locate();
        require(executable.isPresent(), name + " is not installed: set parley.test." + name + " or PARLEY_TEST_"
                + name.toUpperCase(Locale.ROOT).replace('-', '_') + ", or put it on the PATH");
        var pinned = pins().get(name);
        Assertions.assertNotNull(pinned, PINS + " pins no version of " + name);
        var version = version(executable.orElseThrow());
        require(pinned.equals(version), name + " " + version + " is installed, " + PINS + " pins " + pinned);
        return executable.orElseThrow();
    }

    /// {@return the program, wherever it is found, or empty}
    Optional<Path> locate() {
        var cached = located;
        if (cached != null) {
            return cached;
        }
        var key = name.toUpperCase(Locale.ROOT).replace('-', '_');
        var configured = Optional.ofNullable(System.getProperty("parley.test." + name)).filter(text -> !text.isBlank())
                .or(() -> Optional.ofNullable(System.getenv("PARLEY_TEST_" + key)).filter(text -> !text.isBlank()));
        Optional<Path> found = Optional.empty();
        if (configured.isPresent()) {
            found = existing(configured.get().strip());
        } else {
            var path = Optional.ofNullable(System.getenv("PATH")).orElse("");
            for (var entry : path.split(File.pathSeparator)) {
                if (entry.isBlank()) {
                    continue;
                }
                found = existing(entry + File.separator + name);
                if (found.isPresent()) {
                    break;
                }
            }
        }
        located = found;
        return found;
    }

    /// {@return the file, or the file with `.exe` appended, when either exists}
    private static Optional<Path> existing(String candidate) {
        for (var suffix : List.of("", ".exe")) {
            try {
                var path = Path.of(candidate + suffix);
                if (Files.isRegularFile(path)) {
                    return Optional.of(path);
                }
            } catch (RuntimeException malformed) {
                // a malformed PATH entry names no program
            }
        }
        return Optional.empty();
    }

    /// {@return the version the program reports}
    private String version(Path executable) {
        var cached = reported;
        if (cached != null) {
            return cached;
        }
        try {
            var command = new ArrayList<String>();
            command.add(executable.toString());
            command.addAll(versionArguments);
            var process = new ProcessBuilder(command).redirectErrorStream(true).start();
            var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (!process.waitFor(30, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
            for (var line : output.lines().toList()) {
                var matcher = versionPattern.matcher(line.strip());
                if (matcher.find()) {
                    reported = matcher.group(1);
                    return reported;
                }
            }
            reported = "unknown (" + output.strip().lines().findFirst().orElse("no output") + ")";
            return reported;
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new AssertionError("interrupted while asking " + name + " its version", exception);
        }
    }
}
