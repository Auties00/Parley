package com.github.auties00.parley.fuzz;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Replays every seed and every saved finding of the Jazzer fuzz targets through its target, as every build does
/// without Jazzer's agent (`tools/fuzz/README.md`), and keeps the list of targets, the classes declaring them and
/// `tools/fuzz/targets.tsv` in step.
@DisplayName("Jazzer fuzz targets: seeds and saved findings")
class FuzzRegressionTest {
    /// The classes declaring fuzz targets, one per package whose parsers they reach.
    static final List<String> CLASSES = List.of(
            "com.github.auties00.parley.stun.StunFuzzTargets",
            "com.github.auties00.parley.turn.TurnFuzzTargets",
            "com.github.auties00.parley.dtls.DtlsFuzzTargets",
            "com.github.auties00.parley.rtp.RtpFuzzTargets",
            "com.github.auties00.parley.rtp.rtcp.RtcpFuzzTargets",
            "com.github.auties00.parley.rtp.extension.ExtensionFuzzTargets",
            "com.github.auties00.parley.rtp.fec.FecFuzzTargets",
            "com.github.auties00.parley.payload.PayloadFuzzTargets",
            "com.github.auties00.parley.sdp.SdpFuzzTargets",
            "com.github.auties00.parley.ice.IceFuzzTargets",
            "com.github.auties00.parley.ice.IceTcpFuzzTargets",
            "com.github.auties00.parley.datachannel.DcepFuzzTargets",
            "com.github.auties00.parley.mdns.MdnsFuzzTargets",
            "com.github.auties00.parley.sframe.SFrameFuzzTargets",
            "com.github.auties00.parley.harness.trace.TraceFuzzTargets");

    /// A `@FuzzTest` method, as Jazzer's annotation marks it.
    private static final java.util.regex.Pattern FUZZ_TEST = java.util.regex.Pattern.compile("@FuzzTest\\s*\\n\\s*void ");

    static Class<?>[] classes() throws ClassNotFoundException {
        var classes = new Class<?>[CLASSES.size()];
        for (var i = 0; i < classes.length; i++) {
            classes[i] = Class.forName(CLASSES.get(i));
        }
        return classes;
    }

    @TestFactory
    @DisplayName("replays every seed and finding, accepts every valid seed, and counts every input")
    Stream<DynamicNode> replay() throws IOException, ClassNotFoundException {
        return FuzzRegressions.replay(classes());
    }

    @Test
    @DisplayName("lists every class that declares a fuzz target")
    void everyClassListed() throws IOException {
        var declared = new TreeSet<String>();
        var root = Path.of("src", "test", "java");
        try (var files = Files.walk(root)) {
            for (var file : files.filter(path -> path.toString().endsWith("FuzzTargets.java")).toList()) {
                if (FUZZ_TEST.matcher(Files.readString(file)).find()) {
                    var name = root.relativize(file).toString().replace('\\', '/').replace('/', '.');
                    declared.add(name.substring(0, name.length() - ".java".length()));
                }
            }
        }
        assertEquals(declared, new TreeSet<>(CLASSES), "the classes of the replay and those declaring @FuzzTest");
    }

    @Test
    @DisplayName("gives every target a row of targets.tsv and every row a target")
    void everyTargetHasARow() throws ClassNotFoundException {
        var targets = new TreeSet<String>();
        for (var fuzzClass : classes()) {
            for (var method : FuzzTargets.methods(fuzzClass)) {
                targets.add(fuzzClass.getSimpleName() + "." + method.getName());
            }
        }
        assertEquals(targets, new TreeSet<>(FuzzTargets.rows().keySet()), "the targets and the rows of "
                + FuzzTargets.FILE);
        var unapproved = new ArrayList<String>();
        for (var row : FuzzDifferences.rows().values()) {
            if (!row.approved()) {
                unapproved.add(row.id() + ": " + row.reason());
            }
        }
        unapproved.forEach(line -> System.out.println("accepted without the approval of the owner: " + line));
    }
}
