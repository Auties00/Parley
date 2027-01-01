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
///
/// A program of the pinned version can still load a library of another one (a lost `LD_LIBRARY_PATH` loads the
/// system's), so the library a program loaded is held to the pin too: the version `openssl version` names after
/// `Library:`, the version libgnutls logs as it starts (`Enabled GnuTLS <version> logging...` under
/// `GNUTLS_DEBUG_LEVEL=2`), and, for FFmpeg, whose libraries carry versions of their own, each library's runtime
/// version against the one the program was built with (`libavformat 62. 3.100 / 62. 3.100`).
enum Oracle {
    /// OpenSSL's `openssl` (`s_server`, `s_client`).
    OPENSSL("openssl", List.of("version"), Map.of(), Pattern.compile("^OpenSSL (\\S+)"),
            Library.named(Pattern.compile("\\(Library: OpenSSL (\\S+)"), false)),
    /// GnuTLS's `gnutls-cli`.
    GNUTLS_CLI("gnutls-cli", List.of("--version"), Map.of("GNUTLS_DEBUG_LEVEL", "2"),
            Pattern.compile("^gnutls-cli (\\S+)"),
            Library.named(Pattern.compile("Enabled GnuTLS (\\S+) logging"), true)),
    /// GnuTLS's `gnutls-serv`.
    GNUTLS_SERV("gnutls-serv", List.of("--version"), Map.of("GNUTLS_DEBUG_LEVEL", "2"),
            Pattern.compile("^gnutls-serv (\\S+)"),
            Library.named(Pattern.compile("Enabled GnuTLS (\\S+) logging"), true)),
    /// FFmpeg's `ffmpeg`.
    FFMPEG("ffmpeg", List.of("-hide_banner", "-version"), Map.of(), Pattern.compile("^ffmpeg version n?(\\S+)"),
            Library.BUILT_EQUALS_LOADED);

    /// How the version of the library a program loaded is checked.
    ///
    /// @param pattern  the pattern whose first group is the library's version, compared with the pin; `null` to
    ///                 compare, on every line of the form `lib<name> <built> / <loaded>`, the built version with the
    ///                 loaded one
    /// @param required whether the output must name the library's version; older releases of `openssl version`
    ///                 name it only when it differs from the program's
    record Library(Pattern pattern, boolean required) {
        /// FFmpeg's form: every library loaded at the version the program was built with.
        static final Library BUILT_EQUALS_LOADED = new Library(null, true);

        /// The lines of FFmpeg's `-version` that name a library's built and loaded versions.
        private static final Pattern FFMPEG_LIBRARY = Pattern.compile(
                "^(lib\\w+)\\s+([0-9. ]+?)\\s*/\\s*([0-9. ]+)$");

        static Library named(Pattern pattern, boolean required) {
            return new Library(pattern, required);
        }

        /// {@return what is wrong with the library a program's version output names, or empty when it is the pinned
        /// one}
        Optional<String> problem(String name, String output, String pinned) {
            if (pattern == null) {
                var libraries = 0;
                for (var line : output.lines().map(String::strip).toList()) {
                    var matcher = FFMPEG_LIBRARY.matcher(line);
                    if (!matcher.find()) {
                        continue;
                    }
                    libraries++;
                    var built = matcher.group(2).replace(" ", "");
                    var loaded = matcher.group(3).replace(" ", "");
                    if (!built.equals(loaded)) {
                        return Optional.of(name + " was built with " + matcher.group(1) + " " + built
                                + " and loaded " + loaded);
                    }
                }
                return libraries == 0 ? Optional.of(name + " named none of its libraries") : Optional.empty();
            }
            for (var line : output.lines().toList()) {
                var matcher = pattern.matcher(line);
                if (matcher.find()) {
                    return matcher.group(1).equals(pinned) ? Optional.empty()
                            : Optional.of(name + " loaded the library of version " + matcher.group(1) + ", "
                            + PINS + " pins " + pinned);
                }
            }
            return required ? Optional.of(name + " did not name the version of the library it loaded")
                    : Optional.empty();
        }
    }

    /// The pins file, relative to the project directory surefire runs in.
    static final Path PINS = Path.of("tools", "oracles", "oracles.tsv");

    final String name;
    private final List<String> versionArguments;
    private final Map<String, String> versionEnvironment;
    private final Pattern versionPattern;
    private final Library library;

    /// The located program, once looked for.
    private volatile Optional<Path> located;

    /// The output of the program's version command, once asked.
    private volatile String versionOutput;

    Oracle(String name, List<String> versionArguments, Map<String, String> versionEnvironment,
           Pattern versionPattern, Library library) {
        this.name = name;
        this.versionArguments = versionArguments;
        this.versionEnvironment = versionEnvironment;
        this.versionPattern = versionPattern;
        this.library = library;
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
        var output = versionOutput(executable.orElseThrow());
        var version = version(output);
        require(pinned.equals(version), name + " " + version + " is installed, " + PINS + " pins " + pinned);
        var problem = library.problem(name, output, pinned);
        require(problem.isEmpty(), problem.orElse(""));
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

    /// {@return the version the program reports in `output`}
    private String version(String output) {
        for (var line : output.lines().toList()) {
            var matcher = versionPattern.matcher(line.strip());
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        return "unknown (" + output.strip().lines().findFirst().orElse("no output") + ")";
    }

    /// {@return the output of the program's version command}
    private String versionOutput(Path executable) {
        var cached = versionOutput;
        if (cached != null) {
            return cached;
        }
        try {
            var command = new ArrayList<String>();
            command.add(executable.toString());
            command.addAll(versionArguments);
            var builder = new ProcessBuilder(command).redirectErrorStream(true);
            builder.environment().putAll(versionEnvironment);
            var process = builder.start();
            var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (!process.waitFor(30, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
            versionOutput = output;
            return output;
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new AssertionError("interrupted while asking " + name + " its version", exception);
        }
    }
}
