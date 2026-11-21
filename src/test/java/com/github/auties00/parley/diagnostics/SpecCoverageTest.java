package com.github.auties00.parley.diagnostics;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that every source file of an exported package that names an RFC in its documentation carries an `@spec`
/// for it. The few files that name an RFC only to say Parley does not follow it are listed with that RFC.
@DisplayName("documentation specifications")
class SpecCoverageTest {
    private static final Path SOURCES = Path.of("src", "main", "java");
    private static final Pattern EXPORTS = Pattern.compile("^\\s*exports\\s+([\\w.]+)\\s*;", Pattern.MULTILINE);
    private static final Pattern MENTION = Pattern.compile("RFC (\\d{3,4})\\b");
    private static final Pattern SPEC = Pattern.compile("rfc(\\d{3,4})");

    // Each RFC here is named as one Parley does not implement: an obsoleted predecessor, test vectors, or an
    // unsupported extension
    private static final Map<String, Set<String>> NOT_FOLLOWED = Map.of(
            "com/github/auties00/parley/dtls/Hkdf.java", Set.of("8448"),
            "com/github/auties00/parley/stun/StunAttribute.java", Set.of("5389"),
            "com/github/auties00/parley/stun/StunMessage.java", Set.of("5389"),
            "com/github/auties00/parley/turn/TurnCredentials.java", Set.of("5389"),
            "com/github/auties00/parley/turn/package-info.java", Set.of("6062", "7350"));

    @Test
    @DisplayName("gives every RFC an exported file follows an @spec in that file")
    void everyRfcHasSpec() throws IOException {
        var moduleInfo = Files.readString(SOURCES.resolve("module-info.java"));
        var exported = new TreeSet<String>();
        EXPORTS.matcher(moduleInfo).results().forEach(result -> exported.add(result.group(1)));
        assertTrue(!exported.isEmpty(), "no exported package found in " + SOURCES.toAbsolutePath());
        var missing = new ArrayList<String>();
        for (var pkg : exported) {
            var directory = SOURCES.resolve(pkg.replace('.', '/'));
            try (var files = Files.list(directory)) {
                for (var file : files.filter(path -> path.toString().endsWith(".java")).sorted().toList()) {
                    var relative = SOURCES.relativize(file).toString().replace('\\', '/');
                    var specs = new TreeSet<String>();
                    var mentioned = new TreeSet<String>();
                    for (var line : Files.readAllLines(file)) {
                        var trimmed = line.strip();
                        if (!trimmed.startsWith("///")) {
                            continue;
                        }
                        var text = trimmed.substring(3).strip();
                        var matcher = (text.startsWith("@spec") ? SPEC : MENTION).matcher(text);
                        var target = text.startsWith("@spec") ? specs : mentioned;
                        matcher.results().forEach(result -> target.add(result.group(1)));
                    }
                    mentioned.removeAll(specs);
                    mentioned.removeAll(NOT_FOLLOWED.getOrDefault(relative, Set.of()));
                    mentioned.forEach(rfc -> missing.add(relative + ": RFC " + rfc));
                }
            }
        }
        assertTrue(missing.isEmpty(), "RFCs named without an @spec:\n" + String.join("\n", missing));
    }
}
