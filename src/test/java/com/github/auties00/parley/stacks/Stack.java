package com.github.auties00.parley.stacks;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/// A WebRTC stack the stacks tests run as a black-box peer, and the version `tools/stacks/oracles.tsv` pins for it.
///
/// Each stack is an executable: coturn's `turnserver`, or a driver built from `tools/stacks/<stack>/` against the
/// pinned library, found through a system property, then an environment variable, then the `PATH`. A test whose stack
/// is missing, or reports another version than the pinned one, skips itself with the reason, or fails when the run
/// [requires][#required()] every stack, as the CI job that installs them does.
enum Stack {
    /// coturn's TURN server, `parley.stacks.coturn` or `PARLEY_STACKS_COTURN`, else `turnserver` on the `PATH`.
    COTURN("turnserver", "parley.stacks.coturn", "PARLEY_STACKS_COTURN", Map.of("version", "coturn")),

    /// The pion driver (pion/webrtc, pion/ice, pion/dtls, pion/sctp, pion/datachannel), `parley.stacks.pion` or
    /// `PARLEY_STACKS_PION`, else `parley-pion` on the `PATH`.
    PION("parley-pion", "parley.stacks.pion", "PARLEY_STACKS_PION",
            Map.of("version", "pion-webrtc", "sctp", "pion-sctp", "ice", "pion-ice", "dtls", "pion-dtls")),

    /// The pion driver in its bare-association mode (`-mode sctp`: pion/sctp and pion/datachannel over UDP), the
    /// executable of [#PION].
    PION_SCTP("parley-pion", "parley.stacks.pion", "PARLEY_STACKS_PION",
            Map.of("version", "pion-sctp", "datachannel", "pion-datachannel")),

    /// The aiortc driver, `parley.stacks.aiortc` or `PARLEY_STACKS_AIORTC`, else `parley-aiortc` on the `PATH`.
    AIORTC("parley-aiortc", "parley.stacks.aiortc", "PARLEY_STACKS_AIORTC", Map.of("version", "aiortc")),

    /// The libdatachannel driver (libjuice, OpenSSL, usrsctp), `parley.stacks.libdatachannel` or
    /// `PARLEY_STACKS_LIBDATACHANNEL`, else `parley-libdatachannel` on the `PATH`.
    LIBDATACHANNEL("parley-libdatachannel", "parley.stacks.libdatachannel", "PARLEY_STACKS_LIBDATACHANNEL",
            Map.of("version", "libdatachannel"));

    /// The pin table, from the repository root, which is the working directory of the tests.
    static final Path ORACLES = Path.of("tools", "stacks", "oracles.tsv");

    private final String executable;
    private final String property;
    private final String variable;
    private final Map<String, String> versionFields;

    Stack(String executable, String property, String variable, Map<String, String> versionFields) {
        this.executable = executable;
        this.property = property;
        this.variable = variable;
        this.versionFields = versionFields;
    }

    /// {@return the fields of the driver's `ready` line that carry a library version, mapped to the tool of
    /// `oracles.tsv` that pins it; for coturn, the output of `turnserver --version`}
    Map<String, String> versionFields() {
        return versionFields;
    }

    /// {@return the executable, from the system property, the environment variable or the `PATH`, or an empty
    /// optional when none names an existing file}
    Optional<Path> locate() {
        var configured = Optional.ofNullable(System.getProperty(property)).filter(value -> !value.isBlank())
                .or(() -> Optional.ofNullable(System.getenv(variable)).filter(value -> !value.isBlank()));
        if (configured.isPresent()) {
            for (var suffix : List.of("", ".exe")) {
                var path = Path.of(configured.get().strip() + suffix);
                if (Files.isRegularFile(path)) {
                    return Optional.of(path);
                }
            }
            return Optional.empty();
        }
        var path = System.getenv("PATH");
        if (path == null) {
            return Optional.empty();
        }
        for (var entry : path.split(File.pathSeparator)) {
            for (var suffix : List.of("", ".exe")) {
                try {
                    var candidate = Path.of(entry, executable + suffix);
                    if (Files.isRegularFile(candidate)) {
                        return Optional.of(candidate);
                    }
                } catch (RuntimeException malformed) {
                    // A malformed PATH entry names no program
                }
            }
        }
        return Optional.empty();
    }

    /// {@return the executable, skipping the test (or failing a required run) when it is missing}
    Path require() {
        var found = locate();
        require(found.isPresent(), name().toLowerCase(Locale.ROOT) + " is not installed: set " + property + " or "
                + variable + ", or put " + executable + " on the PATH (tools/stacks/install.sh builds it)");
        return found.orElseThrow();
    }

    /// {@return whether this run requires every stack: the system property `parley.interop.required` or the
    /// environment variable `PARLEY_INTEROP_REQUIRED` is `true`, as the CI job that installs the stacks sets}
    static boolean required() {
        return Optional.ofNullable(System.getProperty("parley.interop.required"))
                .or(() -> Optional.ofNullable(System.getenv("PARLEY_INTEROP_REQUIRED")))
                .map(value -> value.strip().toLowerCase(Locale.ROOT))
                .filter("true"::equals)
                .isPresent();
    }

    /// Skips the test unless `condition` holds, or fails it when this run [requires][#required()] every stack.
    static void require(boolean condition, String message) {
        if (required()) {
            Assertions.assertTrue(condition, message + " (parley.interop.required is set, so this fails)");
        } else {
            Assumptions.assumeTrue(condition, message);
        }
    }

    /// {@return whether the stack is installed}
    boolean available() {
        return locate().isPresent();
    }

    /// Checks the versions a stack reported against the pins: a mismatch skips the test, or fails a required run.
    ///
    /// @param reported the reported version of each field of [#versionFields()]
    void checkVersions(Map<String, String> reported) {
        var problems = new ArrayList<String>();
        for (var entry : versionFields.entrySet()) {
            var pinned = pinned(entry.getValue());
            var actual = reported.get(entry.getKey());
            if (!pinned.equals(actual)) {
                problems.add(entry.getValue() + " is " + actual + ", but " + ORACLES + " pins " + pinned);
            }
        }
        require(problems.isEmpty(), name().toLowerCase(Locale.ROOT) + ": " + String.join("; ", problems));
    }

    /// {@return the version `oracles.tsv` pins for `tool` on Linux x86-64, the platform the stacks job runs on}
    ///
    /// @throws AssertionError if the table has no row for it
    static String pinned(String tool) {
        var row = pins().get(tool);
        if (row == null) {
            throw new AssertionError(ORACLES + " has no linux-x64 row for " + tool);
        }
        return row.get(2);
    }

    /// {@return the linux-x64 rows of `oracles.tsv`, by tool, each its seven cells}
    static Map<String, List<String>> pins() {
        try {
            var rows = new LinkedHashMap<String, List<String>>();
            for (var line : Files.readAllLines(ORACLES)) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var cells = List.of(line.split("\t", -1));
                if (cells.size() != 7) {
                    throw new AssertionError(ORACLES + ": a row has " + cells.size() + " cells, not 7: " + line);
                }
                if (cells.get(0).equals("linux-x64")) {
                    rows.put(cells.get(1), cells);
                }
            }
            return rows;
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }
}
