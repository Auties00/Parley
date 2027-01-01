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
            "com.github.auties00.parley.net.NetFuzzTargets",
            "com.github.auties00.parley.transport.SrtpFuzzTargets",
            "com.github.auties00.parley.harness.trace.TraceFuzzTargets");

    /// The compiled tests, where the classes declaring `@FuzzTest` methods are found by reflection.
    private static final Path TEST_CLASSES = Path.of("target", "test-classes");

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
    @DisplayName("lists every class that declares a fuzz target, and declares none outside a *FuzzTargets class")
    void everyClassListed() throws IOException {
        // by reflection over every compiled test class, nested ones included, so neither the form of the annotation
        // (arguments, modifiers, other annotations) nor the name of the file can hide a target; tools/fuzz/fuzz.py
        // scans the sources, and both hold the targets to targets.tsv
        var declared = new TreeSet<String>();
        var outside = new TreeSet<String>();
        var loader = FuzzRegressionTest.class.getClassLoader();
        try (var files = Files.walk(TEST_CLASSES)) {
            for (var file : files.filter(path -> path.toString().endsWith(".class")).toList()) {
                var name = TEST_CLASSES.relativize(file).toString().replace('\\', '/').replace('/', '.');
                name = name.substring(0, name.length() - ".class".length());
                if (name.endsWith("module-info") || name.endsWith("package-info")) {
                    continue;
                }
                Class<?> type;
                try {
                    type = Class.forName(name, false, loader);
                } catch (ClassNotFoundException | LinkageError exception) {
                    throw new AssertionError("cannot load the test class " + name, exception);
                }
                if (FuzzTargets.methods(type).isEmpty()) {
                    continue;
                }
                if (type.getSimpleName().endsWith("FuzzTargets") && type.getEnclosingClass() == null) {
                    declared.add(type.getName());
                } else {
                    outside.add(type.getName());
                }
            }
        }
        assertEquals(new TreeSet<String>(), outside, "@FuzzTest methods outside a top-level *FuzzTargets class, which "
                + "neither the replay nor tools/fuzz/fuzz.py runs");
        assertEquals(declared, new TreeSet<>(CLASSES), "the classes of the replay and those declaring @FuzzTest");
    }

    @Test
    @DisplayName("keeps no seed or saved finding of a target that no longer exists")
    void noOrphanedInputs() throws IOException, ClassNotFoundException {
        // the inputs of a renamed or removed target are never replayed, and a finding there would look saved
        var targets = new TreeSet<String>();
        var seedDirectories = new TreeSet<Path>();
        for (var fuzzClass : classes()) {
            for (var method : FuzzTargets.methods(fuzzClass)) {
                targets.add(fuzzClass.getSimpleName() + "/" + method.getName());
                seedDirectories.add(FuzzTargets.seeds(fuzzClass, method.getName()));
            }
        }
        var orphans = new TreeSet<String>();
        var regressions = Path.of("src", "test", "resources", "fuzz-regressions");
        if (Files.isDirectory(regressions)) {
            try (var classDirectories = Files.list(regressions)) {
                for (var classDirectory : classDirectories.filter(Files::isDirectory).toList()) {
                    try (var methods = Files.list(classDirectory)) {
                        for (var method : methods.toList()) {
                            if (!Files.isDirectory(method) || !targets.contains(classDirectory.getFileName() + "/"
                                    + method.getFileName())) {
                                orphans.add(method.toString().replace('\\', '/'));
                            }
                        }
                    }
                }
            }
        }
        var resources = Path.of("src", "test", "resources");
        try (var files = Files.walk(resources)) {
            for (var inputs : files.filter(path -> Files.isDirectory(path)
                    && path.getFileName().toString().endsWith("Inputs")).toList()) {
                try (var methods = Files.list(inputs)) {
                    for (var method : methods.toList()) {
                        if (!seedDirectories.contains(method)) {
                            orphans.add(method.toString().replace('\\', '/'));
                        }
                    }
                }
            }
        }
        assertEquals(new TreeSet<String>(), orphans, "inputs of no current target, never replayed");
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
