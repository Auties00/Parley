package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.sdp.abnf.Abnf;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the grammar the SDP oracle reads is the RFCs' own: each module names the SHA-256 of the RFC text it was
/// copied from, every rule of it is text of that RFC, every erratum is the corrected text of a verified erratum, and
/// every example of `rfc-examples.txt` is text of its RFC; whitespace is collapsed for the comparison, and the page
/// breaks of the RFC text format are dropped.
///
/// The RFC texts (`rfcNNNN.txt` of rfc-editor.org) and the RFC Editor's `errata.json` are read from the directory
/// named by `parley.harness.sources`, as the literal table's quotes are; without it every case is skipped by name
/// locally and fails in CI, whose workflow fetches them and checks each RFC text against the SHA-256 its module records.
@DisplayName("the SDP grammar sources")
class SdpAbnfSourceTest {
    private static final Pattern SOURCE = Pattern.compile("^;@source (rfc\\d+\\.txt) sha256 ([0-9a-f]{64})$",
            Pattern.MULTILINE);
    private static final Pattern ERRATA = Pattern.compile("^;@errata (\\S+) (\\S+) (\\d+) (\\S+)$", Pattern.MULTILINE);
    private static final Pattern FOOTER = Pattern.compile("(?m)^\\S.*\\[Page \\d+\\]\\s*$");
    private static final Pattern HEADER = Pattern.compile("(?m)^\\f?RFC \\d{4}\\s.*\\s\\d{4}\\s*$");

    private static Path sources() {
        var property = System.getProperty("parley.harness.sources");
        missing(property != null && !property.isBlank(), "parley.harness.sources is not set, so the RFC texts cannot "
                + "be read");
        return Path.of(property);
    }

    private static Path document(String name) {
        var path = sources().resolve(name);
        missing(Files.isRegularFile(path), name + " is not in parley.harness.sources");
        return path;
    }

    /// Skips the calling case by name when a source is missing, locally; fails it in CI (the `CI` environment
    /// variable), where the workflow fetches the RFC texts and `errata.json` (`.github/scripts/fetch-rfc-sources.sh`),
    /// so a grammar that is no longer the RFCs' own text can never pass there by a skip.
    private static void missing(boolean present, String message) {
        if (present) {
            return;
        }
        if (System.getenv("CI") != null) {
            throw new AssertionError(message + "; CI must provide the RFC sources");
        }
        Assumptions.abort(message);
    }

    /// {@return the text with page breaks dropped and every run of whitespace one space}
    static String normalise(String text) {
        var unpaged = HEADER.matcher(FOOTER.matcher(text.replace("\r\n", "\n")).replaceAll("")).replaceAll("");
        return unpaged.replace('\f', ' ').replaceAll("\\s+", " ").strip();
    }

    @TestFactory
    @DisplayName("copies each module from the RFC text its header names")
    Stream<DynamicTest> modules() {
        var tests = new ArrayList<DynamicTest>();
        var abnf = Abnf.load();
        for (var module : abnf.moduleNames()) {
            if (module.equals("errata")) {
                continue;
            }
            var text = resource(module + ".abnf");
            var matcher = SOURCE.matcher(text);
            var digests = new TreeMap<String, String>();
            while (matcher.find()) {
                digests.put(matcher.group(1), matcher.group(2));
            }
            tests.add(DynamicTest.dynamicTest(module + " names its source", () ->
                    assertTrue(!digests.isEmpty(), module + " names no source")));
            for (var entry : digests.entrySet()) {
                tests.add(DynamicTest.dynamicTest(module + " " + entry.getKey() + " digest", () -> {
                    var bytes = Files.readAllBytes(document(entry.getKey()));
                    var digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
                    assertEquals(entry.getValue(), digest, entry.getKey() + " is not the copy " + module
                            + " was written from");
                }));
            }
            for (var rule : abnf.ruleTexts(module).entrySet()) {
                tests.add(DynamicTest.dynamicTest(module + ":" + rule.getKey(), () -> {
                    var rfc = normalise(Files.readString(document(digests.firstKey()), StandardCharsets.UTF_8));
                    var quote = normalise(rule.getValue());
                    // a production the RFC leaves unnamed carries the name extract-abnf.py gives it
                    var unnamed = quote.replaceFirst("^crypto-attribute = ", "");
                    assertTrue(rfc.contains(quote) || rfc.contains(unnamed), () -> module + ":" + rule.getKey()
                            + " is not text of " + digests.firstKey() + ": " + quote);
                }));
            }
        }
        return tests.stream();
    }

    @TestFactory
    @DisplayName("takes each correction from a verified erratum")
    Stream<DynamicTest> errata() {
        var text = resource("errata.abnf");
        var matcher = ERRATA.matcher(text);
        var tests = new ArrayList<DynamicTest>();
        while (matcher.find()) {
            var module = matcher.group(1);
            var rule = matcher.group(2);
            var id = matcher.group(3);
            var status = matcher.group(4);
            var start = matcher.end();
            var next = text.indexOf("\n;@errata", start);
            var body = normalise(text.substring(start, next < 0 ? text.length() : next));
            tests.add(DynamicTest.dynamicTest("erratum " + id + " of " + module + ":" + rule, () -> {
                var entry = erratum(Files.readString(document("errata.json"), StandardCharsets.UTF_8), id);
                assertTrue(!entry.isEmpty(), "no erratum " + id + " in errata.json");
                assertEquals(status, entry.get("errata_status_code"), "erratum " + id + " status");
                assertEquals("Verified", status, "erratum " + id + " is not verified");
                var corrected = normalise(entry.get("correct_text") + " " + entry.get("orig_text"));
                assertTrue(corrected.contains(body), () -> "erratum " + id + " does not hold " + body);
            }));
        }
        assertTrue(!tests.isEmpty(), "errata.abnf holds no erratum");
        return tests.stream();
    }

    @TestFactory
    @DisplayName("takes each example from its RFC")
    Stream<DynamicTest> examples() {
        return RfcExamples.load().stream().map(example -> DynamicTest.dynamicTest(example.id(), () -> {
            var rfc = example.source().replaceFirst("^RFC (\\d+).*", "rfc$1.txt");
            // RFC 8122 folds its example lines with a backslash, which is no part of the line
            // and the folding of a line is whitespace the line does not hold, so whitespace is dropped altogether
            var text = normalise(Files.readString(document(rfc), StandardCharsets.UTF_8).replace("\\\n", "\n"))
                    .replace(" ", "");
            for (var line : example.lines()) {
                var quote = normalise(line).replace(" ", "");
                assertTrue(text.contains(quote), () -> example.id() + ": \"" + line + "\" is not text of " + rfc);
            }
        }));
    }

    /// {@return the string members of the object of erratum `id` in the RFC Editor's `errata.json`, a flat array of
    /// objects whose members are strings; empty when there is none}
    static Map<String, String> erratum(String json, String id) {
        var start = json.indexOf("{\"errata_id\": \"" + id + "\"");
        var members = new TreeMap<String, String>();
        if (start < 0) {
            return members;
        }
        var position = start + 1;
        while (position < json.length() && json.charAt(position) != '}') {
            var key = new StringBuilder();
            position = string(json, json.indexOf('"', position), key);
            position = json.indexOf(':', position) + 1;
            while (Character.isWhitespace(json.charAt(position))) {
                position++;
            }
            var value = new StringBuilder();
            if (json.charAt(position) == '"') {
                position = string(json, position, value);
            } else {
                while (json.charAt(position) != ',' && json.charAt(position) != '}') {
                    value.append(json.charAt(position++));
                }
            }
            members.put(key.toString(), value.toString().strip());
            while (json.charAt(position) == ',' || Character.isWhitespace(json.charAt(position))) {
                position++;
            }
        }
        return members;
    }

    /// Reads the JSON string starting at the quote at `position` into `out`, returning the position after it.
    private static int string(String json, int position, StringBuilder out) {
        var i = position + 1;
        while (json.charAt(i) != '"') {
            var c = json.charAt(i++);
            if (c != '\\') {
                out.append(c);
                continue;
            }
            var escape = json.charAt(i++);
            switch (escape) {
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'u' -> {
                    out.append((char) Integer.parseInt(json.substring(i, i + 4), 16));
                    i += 4;
                }
                default -> out.append(escape);
            }
        }
        return i + 1;
    }

    private static String resource(String name) {
        var path = "/com/github/auties00/parley/harness/sdp/abnf/" + name;
        try (InputStream input = SdpAbnfSourceTest.class.getResourceAsStream(path)) {
            if (input == null) {
                throw new IllegalStateException("missing " + path);
            }
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }

    /// {@return the lines of `text`}
    static List<String> lines(String text) {
        return text.lines().toList();
    }
}
