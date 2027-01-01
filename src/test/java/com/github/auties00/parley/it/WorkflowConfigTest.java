package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the CI workflows for what the README promises about them: the gating interop jobs run the browser
/// versions the README names, Chrome on Windows too; the codec interop tests gate a change against the FFmpeg and
/// OpenH264 releases the pin file names, built from checked archives; the test suite runs on Linux aarch64, both
/// kernel paths; a
/// scheduled workflow runs the fuzz tests on a new seed and the interop scenarios against the current browsers; and
/// every random source a test seeds draws from the seed and scale that campaign sets, unless a comment says why its
/// seed is fixed.
@DisplayName("The CI workflows")
class WorkflowConfigTest {
    private static String read(String name) throws IOException {
        return Files.readString(Path.of(".github", "workflows", name)).replace("\r\n", "\n");
    }

    /// {@return the text of the job `name` in `workflow`, up to the next job}
    private static String job(String workflow, String name) {
        var start = workflow.indexOf("\n  " + name + ":\n");
        assertTrue(start >= 0, "job " + name);
        var next = Pattern.compile("\n  [a-z][a-z-]*:\n").matcher(workflow);
        var end = next.find(start + 1) ? next.start() : workflow.length();
        return workflow.substring(start, end);
    }

    @Test
    @DisplayName("gate on the browser versions the README names, Chrome on Linux and Windows")
    void pinnedBrowsers() throws IOException {
        var ci = read("ci.yml");
        var readme = Files.readString(Path.of("README.md")).replace("\r\n", "\n");
        var chrome = job(ci, "chrome");
        var chromeVersion = Pattern.compile("chrome-version: (\\S+)").matcher(chrome);
        assertTrue(chromeVersion.find(), "a Chrome version");
        assertTrue(chromeVersion.group(1).matches("\\d+(\\.\\d+){3}"), "Chrome pinned: " + chromeVersion.group(1));
        assertTrue(readme.contains("Chrome for Testing " + chromeVersion.group(1)), "the README names Chrome "
                + chromeVersion.group(1));
        assertTrue(chrome.contains("windows-latest") && chrome.contains("ubuntu-latest"), "Chrome on Linux and Windows");
        var firefoxVersion = Pattern.compile("firefox-version: (\\S+)").matcher(job(ci, "firefox"));
        assertTrue(firefoxVersion.find(), "a Firefox version");
        assertTrue(firefoxVersion.group(1).matches("\\d+(\\.\\d+)+"), "Firefox pinned: " + firefoxVersion.group(1));
        assertTrue(readme.replace("\n  ", " ").contains("Firefox " + firefoxVersion.group(1)), "the README names Firefox "
                + firefoxVersion.group(1));
    }

    @Test
    @DisplayName("are described in the README's CI section with the browser versions that gate a change")
    void readmeCiSection() throws IOException {
        var ci = read("ci.yml");
        var readme = Files.readString(Path.of("README.md")).replace("\r\n", "\n");
        var start = readme.indexOf("The [CI workflow][ci]");
        assertTrue(start >= 0, "the README's CI section");
        var section = readme.substring(start, readme.indexOf("\n## ", start)).replace("\n  ", " ");
        var chrome = value(job(ci, "chrome"), "chrome-version");
        var firefox = value(job(ci, "firefox"), "firefox-version");
        assertTrue(section.contains("Chrome for Testing " + chrome), "the CI section names Chrome " + chrome);
        assertTrue(section.contains("Firefox " + firefox), "the CI section names Firefox " + firefox);
        var gating = section.contains("nightly") ? section.substring(0, section.indexOf("nightly")) : section;
        assertTrue(!gating.contains("stable Chrome") && !gating.contains("latest Firefox"),
                "the browsers every push is gated on are pinned, not the current releases: " + gating);
        assertTrue(section.contains("[nightly workflow][nightly]"), "the CI section names the nightly workflow");
        assertTrue(readme.contains("\n[nightly]: https://github.com/Auties00/Parley/actions/workflows/nightly.yml\n"),
                "the nightly workflow link");
    }

    @Test
    @DisplayName("gate on the codec interop tests against the pinned FFmpeg and OpenH264 releases")
    void codecInterop() throws IOException {
        var codecs = job(read("ci.yml"), "codecs");
        assertFalse(codecs.contains("continue-on-error"), "a codec interop failure fails the change");
        var runner = Pattern.compile("\n    runs-on: (\\S+)\n").matcher(codecs);
        assertTrue(runner.find(), "a runner");
        assertFalse(runner.group(1).contains("latest") || runner.group(1).contains("${{"),
                "a fixed runner image, whose libraries FFmpeg links to: " + runner.group(1));
        assertTrue(codecs.contains("-Pinterop") && codecs.contains("-Dparley.interop.required=true"),
                "the interop profile, with a missing program failing instead of skipping");
        assertTrue(codecs.contains("bash .github/scripts/install-interop-tools.sh "),
                "the programs built from the pins");
        assertTrue(codecs.contains("bash .github/scripts/install-interop-tools.test.sh"), "the installer tested");
        assertTrue(codecs.contains("test-accounting.py check --job \"codecs\""), "the tests accounted for");
        assertFalse(codecs.contains("/releases/download/latest/") || codecs.contains("master-latest"),
                "no build that moves with upstream");
        var installer = Files.readString(Path.of(".github", "scripts", "install-interop-tools.sh"));
        assertTrue(installer.contains("sha256sum -c"), "every archive checked against its pin");
        var readme = Files.readString(Path.of("README.md")).replace("\r\n", "\n");
        for (var tool : List.of("ffmpeg", "openh264")) {
            var row = Files.readAllLines(ExternalTool.PINS).stream().filter(line -> line.startsWith(tool + "\t"))
                    .findFirst().orElseThrow(() -> new AssertionError("no pin of " + tool)).split("\t");
            assertEquals(4, row.length, tool + ": release, archive and SHA-256");
            assertTrue(row[2].startsWith("https://") && row[2].contains(row[1]), tool + "'s archive names its release");
            assertTrue(row[3].matches("[0-9a-f]{64}"), tool + "'s SHA-256");
            var name = tool.equals("ffmpeg") ? "FFmpeg " : "OpenH264 ";
            assertTrue(readme.contains(name + row[1]), "the README names " + name + row[1]);
        }
    }

    @Test
    @DisplayName("test on Linux aarch64 with both kernel paths")
    void aarch64() throws IOException {
        var ci = read("ci.yml");
        assertTrue(job(ci, "test").contains("ubuntu-24.04-arm"), "an aarch64 runner");
        var scalar = job(ci, "scalar");
        assertTrue(scalar.contains("os: [ubuntu-latest, ubuntu-24.04-arm]"), "the scalar kernels on each Linux runner");
        assertTrue(scalar.contains("-Dparley.vector=false"), "the scalar kernels selected");
    }

    @Test
    @DisplayName("run a scheduled fuzz campaign on a new seed and interop against the current browsers")
    void nightly() throws IOException {
        var nightly = read("nightly.yml");
        assertTrue(nightly.contains("\n  schedule:\n    - cron: "), "a schedule");
        var fuzz = job(nightly, "fuzz");
        assertTrue(fuzz.contains("github.run_id"), "a new seed each run");
        assertTrue(fuzz.contains("-Dparley.fuzz.seed=$FUZZ_SEED"), "the seed passed to the tests");
        assertTrue(fuzz.contains("-Dparley.fuzz.scale=$FUZZ_SCALE"), "a larger scale");
        assertTrue(fuzz.contains("if: failure()") && fuzz.contains("replay:"), "the replay command on failure");
        var tests = Pattern.compile("FUZZ_TESTS: (\\S+)").matcher(fuzz);
        assertTrue(tests.find());
        var listed = new TreeSet<>(List.of(tests.group(1).split(",")));
        for (var name : listed) {
            // -Dtest selects every class of a simple name, and two packages may hold one (bytes and kernel each have
            // a ByteKernelsTest): the name draws when one of its classes does, whatever order the walk visits them in
            List<Path> classes;
            try (var sources = Files.walk(Path.of("src", "test", "java"))) {
                classes = sources.filter(path -> path.getFileName().toString().equals(name + ".java")).sorted().toList();
            }
            assertTrue(!classes.isEmpty(), "no test class " + name);
            var draws = false;
            for (var source : classes) {
                draws |= CAMPAIGN_CALL.matcher(Files.readString(source)).find();
            }
            assertTrue(draws, name + " draws from FuzzInputs");
        }
        var unlisted = new TreeSet<>(fuzzTests());
        unlisted.removeAll(listed);
        assertEquals(Set.of(), unlisted, "every test drawing from FuzzInputs runs in the fuzz campaign");
        assertEquals("stable", value(job(nightly, "chrome-latest"), "chrome-version"));
        assertEquals("latest", value(job(nightly, "firefox-latest"), "firefox-version"));
    }

    @Test
    @DisplayName("draw every random input of the tests from a seed, so a failure replays")
    void seededRandomness() throws IOException {
        // Split, so this source does not match itself
        var patterns = List.of("new " + "Random()", "new java.util." + "Random()");
        var unseeded = new ArrayList<String>();
        try (var sources = Files.walk(Path.of("src", "test", "java"))) {
            for (var source : sources.filter(path -> path.toString().endsWith(".java")).toList()) {
                var lines = Files.readAllLines(source);
                for (var index = 0; index < lines.size(); index++) {
                    var line = lines.get(index);
                    if (patterns.stream().anyMatch(line::contains)) {
                        unseeded.add(source.getFileName() + ":" + (index + 1));
                    }
                }
            }
        }
        assertEquals(List.of(), unseeded, "draw from FuzzInputs or a fixed seed");
    }

    @Test
    @DisplayName("scale the loop that draws from each FuzzInputs source, so a campaign's larger scale reaches it")
    void scaledFuzzLoops() throws IOException {
        var fixed = new ArrayList<String>();
        try (var sources = Files.walk(Path.of("src", "test", "java"))) {
            for (var source : sources.filter(path -> path.toString().endsWith("Test.java")
                    && !path.getFileName().toString().equals("FuzzInputsTest.java")).toList()) {
                var lines = Files.readAllLines(source);
                for (var index = 0; index < lines.size(); index++) {
                    if (!FUZZ_CALL.matcher(lines.get(index)).find()) {
                        continue;
                    }
                    // the first counted loop after the source is the one drawing from it
                    for (var next = index; next < Math.min(lines.size(), index + LOOP_LOOKAHEAD); next++) {
                        var loop = COUNTED_LOOP.matcher(lines.get(next));
                        if (loop.find()) {
                            var bound = LARGE_LITERAL.matcher(loop.group(1));
                            if (bound.find()) {
                                fixed.add(source.getFileName() + ":" + (next + 1) + " " + bound.group());
                            }
                            break;
                        }
                    }
                }
            }
        }
        assertEquals(List.of(), fixed, "bound the loop with FuzzInputs.iterations");
    }

    @Test
    @DisplayName("seed every random source of a test from FuzzInputs, unless a comment says why its seed is fixed")
    void randomizedTestsDrawFromFuzzInputs() throws IOException {
        var fixed = new ArrayList<String>();
        try (var sources = Files.walk(Path.of("src", "test", "java"))) {
            for (var source : sources.filter(path -> path.toString().endsWith("Test.java")
                    && !path.getFileName().toString().equals("FuzzInputsTest.java")).toList()) {
                var name = source.getFileName().toString().replace(".java", "");
                fixed.addAll(fixedSeeds(name, Files.readAllLines(source)));
            }
        }
        assertEquals(List.of(), fixed, "seed the test with FuzzInputs.random, or say why its seed is fixed in a '"
                + SEED_NOTE + "' comment on the line before");
    }

    @Test
    @DisplayName("find every fixed seed with no note, whatever the test's name, comments or class")
    void fixedSeedGuard() {
        // Split, so this source does not match itself
        var seeded = "        var random = new " + "Random(42);";
        var mutations = List.of("    @Test", "    @DisplayName(\"throws only StunFormatException for every single-byte "
                + "mutation\")", "    void mutations() {", seeded, "    }");
        assertEquals(List.of("StunMessageTest:4"), fixedSeeds("StunMessageTest", mutations));
        // shaped like a cross-format matrix: a neutral name, the random input named only in a comment
        var matrix = List.of("    @Test", "    @DisplayName(\"refuses, in every pair of formats, the packets one "
                        + "parsed\")", "    void crossFormatMatrix() throws PayloadFormatException {",
                "        var formats = everyFormat();", "        var random = new " + "Random(13);",
                "        for (var source : formats) {", "            // Random payloads, of every packet type",
                "            for (var attempt = 0; attempt < 2000; attempt++) {",
                "                parser.parse(payload(random));", "            }", "        }", "    }");
        assertEquals(List.of("X:5"), fixedSeeds("X", matrix));
        var fixture = List.of("    @Test", "    @DisplayName(\"parses a frame\")", "    void parse() {", seeded, "    }");
        assertEquals(List.of("X:4"), fixedSeeds("X", fixture));
        var inline = List.of("    void send() {", "        new java.util." + "Random(1).nextBytes(payload);", "    }");
        assertEquals(List.of("X:2"), fixedSeeds("X", inline));
        var splittable = List.of("    @Test", "    void addresses() {",
                "        var random = new " + "SplittableRandom(0x5EED_0009L);", "    }");
        assertEquals(List.of("X:3"), fixedSeeds("X", splittable));
        var noted = List.of("    @Test", "    @DisplayName(\"parses a frame\")", "    void parse() {",
                "        " + SEED_NOTE + "the payload's content is irrelevant", seeded, "    }");
        assertEquals(List.of(), fixedSeeds("X", noted));
        var sameLine = List.of("    void parse() {", seeded + " " + SEED_NOTE + "the key material is irrelevant",
                "    }");
        assertEquals(List.of(), fixedSeeds("X", sameLine));
    }

    @Test
    @DisplayName("run no failed test again, so a test that fails once fails the change")
    void noReruns() throws IOException {
        for (var name : List.of("ci.yml", "nightly.yml")) {
            assertFalse(read(name).contains("rerunFailingTestsCount"), name + " asks surefire for reruns");
        }
        var pom = Files.readString(Path.of("pom.xml"));
        assertTrue(pom.contains("<rerunFailingTestsCount>0</rerunFailingTestsCount>"),
                "the pom fixes the rerun count at 0, whatever the command line says");
        assertFalse(Pattern.compile("<rerunFailingTestsCount>[1-9]").matcher(pom).find(), "a rerun in the pom");
    }

    @Test
    @DisplayName("account for the tests of every job that runs them and upload its reports whatever the result")
    void accounting() throws IOException {
        for (var name : List.of("ci.yml", "nightly.yml")) {
            var workflow = read(name);
            for (var id : jobs(workflow)) {
                var job = job(workflow, id);
                for (var step : job.split("\n      - ")) {
                    if (step.contains("actions/upload-artifact")) {
                        assertTrue(step.contains("if: always()"), name + " " + id + " uploads only sometimes: " + step);
                    }
                }
                if (id.equals("contention")) {
                    assertTrue(job.contains("bash .github/scripts/contention.sh"), "the contention job runs the script");
                    continue;
                }
                var runsTests = Pattern.compile("mvn -B -ntp (?:test|verify)(?![^\n]*-DskipTests)").matcher(job).find();
                if (!runsTests) {
                    continue;
                }
                assertTrue(job.contains("2>&1 | tee maven-test.log"), name + " " + id + " keeps the Maven log");
                var check = Pattern.compile("- name: Account for the tests\n\\s+if: always\\(\\)\n\\s+run: \\|\n.*\n"
                        + ".*test-accounting\\.py check --job \"[^\"]+\" --log maven-test\\.log "
                        + "(?:--executions (?:\"[^\"]*\"|\\S+) )?--out").matcher(job);
                assertTrue(check.find(), name + " " + id + " accounts for its tests whatever their result");
                if (name.equals("ci.yml") && List.of("test", "scalar", "hang").contains(id)) {
                    // Maven stops at the first failed surefire execution unless it ignores test failures, and the
                    // tests of the executions it never reached would be planned nowhere
                    assertTrue(job.contains("-Dmaven.test.failure.ignore=true"), name + " " + id
                            + " runs every surefire execution whatever the first one found");
                    assertTrue(job.contains("--executions "), name + " " + id + " names the executions it must run");
                }
                var upload = job.substring(job.indexOf("- name: Upload the test reports"));
                assertTrue(upload.contains("target/surefire-reports/") && upload.contains("target/test-accounting/")
                        && upload.contains("maven-test.log"), name + " " + id + " uploads reports, accounting and log");
            }
        }
        var script = Files.readString(Path.of(".github", "scripts", "contention.sh"));
        assertTrue(script.contains("test-accounting.py check") && script.contains("test-accounting.py rounds"),
                "every contention round is accounted for");
    }

    @Test
    @DisplayName("fail a test that every job skipped, over the outcomes of every job of ci.yml that runs tests")
    void skippedEverywhere() throws IOException {
        var ci = read("ci.yml");
        var skips = job(ci, "skips");
        assertTrue(skips.contains("    if: always()\n"), "the skips job runs whatever the other jobs did");
        var needs = Pattern.compile("needs: \\[([^\\]]+)]").matcher(skips);
        assertTrue(needs.find(), "the skips job waits for the test jobs");
        var needed = Set.of(needs.group(1).split(",\\s*"));
        var jobs = Pattern.compile("--jobs (\\S+)").matcher(skips);
        assertTrue(jobs.find(), "the skips job names the jobs whose outcomes it needs");
        var named = Set.of(jobs.group(1).split(","));
        for (var id : jobs(ci)) {
            var job = job(ci, id);
            if (id.equals("contention")) {
                assertTrue(needed.contains(id), "the skips job waits for the contention job");
                continue;
            }
            var check = Pattern.compile("test-accounting\\.py check --job \"([^\"$]+)(\\$\\{\\{ matrix\\.os }})?\"")
                    .matcher(job);
            if (!check.find()) {
                continue;
            }
            assertTrue(needed.contains(id), "the skips job waits for " + id);
            if (check.group(2) == null) {
                assertTrue(named.contains(check.group(1)), "the skips job counts " + check.group(1));
                continue;
            }
            var systems = Pattern.compile("os: \\[([^\\]]+)]").matcher(job);
            assertTrue(systems.find(), id + " has a matrix");
            for (var system : systems.group(1).split(",\\s*")) {
                assertTrue(named.contains(check.group(1) + system), "the skips job counts " + check.group(1) + system);
            }
        }
        var approved = Files.readAllLines(Path.of(".github", "test-accounting", "approved-skips.tsv"));
        for (var line : approved) {
            if (!line.isBlank() && !line.startsWith("#")) {
                assertEquals(4, line.split("\t").length, "an approved skip names the owner's approval: " + line);
            }
        }
    }

    @Test
    @DisplayName("run every test that asks RealtimeTimer, and the classes that failed under load, under contention")
    void contention() throws IOException {
        var script = Files.readString(Path.of(".github", "scripts", "contention.sh")).replace("\r\n", "\n");
        var tests = Pattern.compile("\nTESTS=\"([^\"]+)\"").matcher(script);
        assertTrue(tests.find(), "the contention script lists its tests");
        var listed = new TreeSet<>(List.of(tests.group(1).split(",")));
        var expected = new TreeSet<>(List.of("ActiveTcpSourceAddressTest", "ReadmeSamplesTest",
                "PeerContractsTest", "SctpTransportResetBoundsTest"));
        // split, so this source does not match itself
        var reader = Pattern.compile("RealtimeTimer" + "\\.(?:assumeRealtime|precise)\\(");
        try (var sources = Files.walk(Path.of("src", "test", "java"))) {
            for (var source : sources.filter(path -> path.toString().endsWith("Test.java")).toList()) {
                if (reader.matcher(Files.readString(source)).find()) {
                    expected.add(source.getFileName().toString().replace(".java", ""));
                }
            }
        }
        for (var name : listed) {
            try (var sources = Files.walk(Path.of("src", "test", "java"))) {
                assertTrue(sources.anyMatch(path -> path.getFileName().toString().equals(name + ".java")),
                        "no test class " + name);
            }
        }
        var missing = new TreeSet<>(expected);
        missing.removeAll(listed);
        assertEquals(Set.of(), missing, "the contention job runs these too");
        assertTrue(script.contains("\"-Dparley.test.jvmArgs=-XX:ActiveProcessorCount=2\""), "two processors");
        assertTrue(script.contains("burners=$((cores * 2))"), "twice as many busy loops as processors");
        assertTrue(Files.readString(Path.of("pom.xml")).contains("-Dsun.net.useExclusiveBind=false ${parley.test.jvmArgs}"),
                "the pom passes the options to the test JVMs");
        var contention = job(read("ci.yml"), "contention");
        assertTrue(contention.contains("os: [ubuntu-latest, windows-latest, macos-latest]"), "on every system");
        assertFalse(contention.contains("continue-on-error"), "a failure under contention fails the change");
    }

    /// {@return the ids of the jobs of `workflow`, in order}
    private static List<String> jobs(String workflow) {
        var ids = new ArrayList<String>();
        var start = workflow.indexOf("\njobs:\n");
        assertTrue(start >= 0, "a jobs section");
        var matcher = Pattern.compile("\n  ([a-z][a-z-]*):\n").matcher(workflow);
        var at = start;
        while (matcher.find(at)) {
            ids.add(matcher.group(1));
            at = matcher.end() - 1;
        }
        return ids;
    }

    /// {@return the lines of the test class `name`, whose source is `lines`, that seed a random source of their own
    /// with no [#SEED_NOTE] on the line or the line before}
    ///
    /// Every such line is flagged, whatever the method's name or the class: a name or a comment says too little to
    /// tell a fuzz loop from a fixture, and a fixed seed the campaign does not reach must say why.
    private static List<String> fixedSeeds(String name, List<String> lines) {
        var fixed = new ArrayList<String>();
        for (var index = 0; index < lines.size(); index++) {
            if (FIXED_RANDOM.matcher(lines.get(index)).find() && !lines.get(index).contains(SEED_NOTE)
                    && (index == 0 || !lines.get(index - 1).contains(SEED_NOTE))) {
                fixed.add(name + ":" + (index + 1));
            }
        }
        return fixed;
    }

    /// The comment that says why a test's random source keeps a fixed seed the campaign does not reach.
    private static final String SEED_NOTE = "// seed: ";

    /// A `Random` or `SplittableRandom` a test seeds itself, which neither the campaign seed nor its scale reaches;
    /// split, so this source does not match itself.
    private static final Pattern FIXED_RANDOM = Pattern.compile(
            "new " + "(?:java\\.util\\.)?(?:Splittable)?Random\\(");

    /// The lines after a `FuzzInputs.random` call searched for the loop that draws from it.
    private static final int LOOP_LOOKAHEAD = 12;

    /// The header of a counted `for` loop, capturing its condition.
    private static final Pattern COUNTED_LOOP = Pattern.compile("\\bfor \\([^;]*;([^;]*);");

    /// A numeric literal of a thousand or more, as a fuzz loop's fixed round count is written.
    private static final Pattern LARGE_LITERAL = Pattern.compile("(?<![\\w.(])\\d[\\d_]{3,}(?![\\w)])");

    /// A call of `FuzzInputs.random`, or of `TraceCampaign.cases`, whose scenarios draw from it, not the name quoted in
    /// a string.
    private static final Pattern FUZZ_CALL = Pattern.compile("(?<!\")(FuzzInputs\\.random|TraceCampaign\\.cases)\\(");

    /// A [#FUZZ_CALL], or the creation of a model check (`harness.model.ModelCheck`), whose families draw their seeds
    /// from `FuzzInputs`: what makes a test class one of the fuzz campaign's.
    private static final Pattern CAMPAIGN_CALL = Pattern.compile("(?<!\")(FuzzInputs\\.random|TraceCampaign\\.cases|new ModelCheck)\\(");

    /// {@return the test classes that draw from `FuzzInputs`, directly, through the trace campaign or through a model
    /// check, except the harness's own test}
    private static Set<String> fuzzTests() throws IOException {
        var names = new TreeSet<String>();
        try (var sources = Files.walk(Path.of("src", "test", "java"))) {
            for (var source : sources.filter(path -> path.toString().endsWith("Test.java")).toList()) {
                var name = source.getFileName().toString().replace(".java", "");
                if (!name.equals("FuzzInputsTest") && CAMPAIGN_CALL.matcher(Files.readString(source)).find()) {
                    names.add(name);
                }
            }
        }
        return names;
    }

    private static String value(String job, String key) {
        var matcher = Pattern.compile(key + ": (\\S+)").matcher(job);
        assertTrue(matcher.find(), key);
        return matcher.group(1);
    }
}
