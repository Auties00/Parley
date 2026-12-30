package com.github.auties00.parley.harness.literals;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Assumptions;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Checks the literal table itself: every line reads, every check class exists and declares the `literals()` factory
/// that accounts for its rows, and every quote is the text of its source.
///
/// README and Javadoc quotes are checked against the files of this checkout on every run. RFC, W3C, WHATWG and draft
/// quotes are checked against copies of those documents in the directory named by `parley.harness.sources`
/// (`rfc6762.txt`, `webrtc.html`, `fetch.html`, `draft-ietf-rmcat-gcc-02.txt`, ...: `.github/literal-sources.tsv`
/// names each with a URL of a version that never changes and its SHA-256); without the property those quotes are
/// skipped by name, never passed, and under `parley.harness.strict` they fail.
@DisplayName("the literal table")
class LiteralTableTest {
    /// The system property naming the directory of source documents.
    static final String SOURCES_PROPERTY = "parley.harness.sources";

    /// The system property that turns the skip of a quote whose source cannot be read into a failure; the CI test
    /// jobs set it, with the sources of `.github/literal-sources.tsv`.
    static final String STRICT_PROPERTY = "parley.harness.strict";

    private static final Pattern RFC = Pattern.compile("RFC (\\d+).*");

    @Test
    @DisplayName("reads every line, with unique ids")
    void readsEveryLine() {
        var table = LiteralTable.load();
        assertTrue(table.rejected().isEmpty(), () -> "rejected lines: " + table.rejected());
        assertTrue(table.rows().size() > 0, "the table is empty");
    }

    @Test
    @DisplayName("names check classes that exist and account for their rows through literals()")
    void checkClassesExist() {
        var byCheck = new TreeMap<String, Integer>();
        for (var row : LiteralTable.load().rows()) {
            byCheck.merge(row.check(), 1, Integer::sum);
        }
        var problems = new ArrayList<String>();
        for (var entry : byCheck.entrySet()) {
            try {
                var type = Class.forName(entry.getKey());
                var method = type.getDeclaredMethod("literals");
                if (!method.isAnnotationPresent(TestFactory.class)) {
                    problems.add(entry.getKey() + ".literals() is not a @TestFactory");
                }
            } catch (ClassNotFoundException exception) {
                problems.add(entry.getKey() + " does not exist (" + entry.getValue() + " rows)");
            } catch (NoSuchMethodException exception) {
                problems.add(entry.getKey() + " declares no literals() factory");
            }
        }
        assertTrue(problems.isEmpty(), () -> String.join("\n", problems));
    }

    @TestFactory
    @DisplayName("quotes the text of each source")
    Stream<DynamicTest> quotesTheirSource() {
        var sources = System.getProperty(SOURCES_PROPERTY);
        var cache = new TreeMap<String, String>();
        return LiteralTable.load().rows().stream().map(row -> DynamicTest.dynamicTest(row.id() + " (" + row.source() + ")", () -> {
            var document = document(row.source(), sources);
            if (document == null) {
                fail(row.id() + ": no document is known for the source " + row.source());
            }
            var local = row.source().startsWith("README") || row.source().startsWith("Javadoc ");
            if (local) {
                assertTrue(Files.exists(document), () -> row.id() + ": " + document + " is missing");
            } else if (sources == null) {
                missing(row.id() + ": " + SOURCES_PROPERTY + " is not set, so " + row.source() + " cannot be read");
            } else if (!Files.exists(document)) {
                missing(row.id() + ": " + document + " is not in " + SOURCES_PROPERTY);
            }
            var html = document.toString().endsWith(".html");
            var text = cache.computeIfAbsent(document.toString(), key -> normalise(read(document), html));
            var quote = normalise(row.quote(), false);
            assertTrue(text.contains(quote), () -> row.id() + ": \"" + row.quote() + "\" is not in " + document);
        }));
    }

    /// Skips a quote whose source cannot be read, or fails it under [#STRICT_PROPERTY]: an outside judge that is
    /// missing is a visible skip locally and a failure in CI.
    private static void missing(String reason) {
        if (Boolean.getBoolean(STRICT_PROPERTY)) {
            fail(reason + " (" + STRICT_PROPERTY + " is set: the CI test jobs fetch the sources with"
                    + " .github/scripts/fetch-literal-sources.sh)");
        }
        Assumptions.abort(reason);
    }

    /// {@return the file of a source: the README, a main source file, or a copy in the sources directory}
    private static Path document(String source, String sources) {
        if (source.startsWith("README")) {
            return Path.of("README.md");
        }
        if (source.startsWith("Javadoc ")) {
            var type = source.substring("Javadoc ".length()).split("\\s+")[0];
            return Path.of("src/main/java/com/github/auties00/parley", type + ".java");
        }
        var directory = sources == null ? null : Path.of(sources);
        String name;
        var rfc = RFC.matcher(source);
        if (rfc.matches()) {
            name = "rfc" + rfc.group(1) + ".txt";
        } else if (source.startsWith("W3C webrtc-priority")) {
            name = "webrtc-priority.html";
        } else if (source.startsWith("W3C webrtc-extensions")) {
            name = "webrtc-extensions.html";
        } else if (source.startsWith("W3C webrtc")) {
            name = "webrtc.html";
        } else if (source.startsWith("WHATWG fetch")) {
            name = "fetch.html";
        } else if (source.startsWith("draft-")) {
            name = source.split("\\s+")[0] + ".txt";
        } else {
            return null;
        }
        return directory == null ? Path.of(name) : directory.resolve(name).toAbsolutePath();
    }

    private static String read(Path document) {
        try {
            return Files.readString(document, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new AssertionError("cannot read " + document, exception);
        }
    }

    /// {@return text with markup (of an HTML document), Javadoc and RFC page furniture removed and every run of white space made one space}
    static String normalise(String text, boolean html) {
        var plain = (html ? text.replaceAll("(?s)<[^>]*>", " ") : text)
                .replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
                .replace("&quot;", "\"").replace("&#39;", "'")
                .replaceAll("(?m)^\\s*///\\s?", " ")
                .replaceAll("(?m)^\\S.*\\[Page \\d+\\]\\s*$", " ")
                .replaceAll("(?m)^\\f?RFC \\d+ .*\\d{4}\\s*$", " ")
                .replace('`', ' ')
                .replace('\u00a0', ' ').replace('\u201c', '"').replace('\u201d', '"').replace('\u2019', '\'');
        return plain.replaceAll("\\s+", " ").trim();
    }

    @Test
    @DisplayName("names the seven columns in its header")
    void header() throws IOException {
        try (var stream = LiteralTable.class.getResourceAsStream(LiteralTable.RESOURCE)) {
            assertTrue(stream != null, "the table is missing");
            var first = new String(stream.readAllBytes(), StandardCharsets.UTF_8).lines()
                    .filter(line -> line.startsWith("# id")).findFirst().orElseThrow();
            assertEquals("# id\trule\tvalue\tunit\tsource\tquote\tcheck", first);
        }
    }

    /// {@return the number of rows per check class, for messages}
    static Map<String, Integer> rowsByCheck() {
        var counts = new TreeMap<String, Integer>();
        for (var row : LiteralTable.load().rows()) {
            counts.merge(row.check(), 1, Integer::sum);
        }
        return counts;
    }
}
