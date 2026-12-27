package com.github.auties00.parley.fuzz;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.nio.file.Files;

/// Writes the committed seeds of every fuzz target from the `seeds()` method of its class ([FuzzSeeds]); it runs only
/// with `-Dparley.fuzz.writeSeeds=true`:
///
/// ```text
/// mvn test -Dtest=FuzzSeedWriter -Dparley.fuzz.writeSeeds=true -Dsurefire.failIfNoSpecifiedTests=false
/// ```
///
/// It writes each seed it declares and leaves every other file of the seed directories alone.
@DisplayName("Jazzer fuzz targets: seed writer")
class FuzzSeedWriter {
    @Test
    @EnabledIfSystemProperty(named = "parley.fuzz.writeSeeds", matches = "true")
    @DisplayName("writes the seeds every fuzz target class declares")
    void write() throws Exception {
        var written = 0;
        var failures = new java.util.ArrayList<Throwable>();
        for (var name : FuzzRegressionTest.CLASSES) {
            var fuzzClass = Class.forName(name);
            var method = fuzzClass.getDeclaredMethod("seeds");
            method.setAccessible(true);
            FuzzSeeds seeds;
            try {
                seeds = (FuzzSeeds) method.invoke(null);
            } catch (java.lang.reflect.InvocationTargetException exception) {
                failures.add(new AssertionError(name + " could not make its seeds", exception.getCause()));
                continue;
            }
            for (var target : seeds.seeds().entrySet()) {
                var directory = FuzzTargets.seeds(fuzzClass, target.getKey());
                Files.createDirectories(directory);
                for (var seed : target.getValue().entrySet()) {
                    Files.write(directory.resolve(seed.getKey()), seed.getValue());
                    written++;
                }
            }
        }
        System.out.println("wrote " + written + " seeds");
        if (!failures.isEmpty()) {
            var failure = new AssertionError(failures.size() + " classes could not make their seeds");
            failures.forEach(failure::addSuppressed);
            throw failure;
        }
    }

    @Test
    @DisplayName("the committed seeds are the bytes every fuzz target class declares")
    void committed() throws Exception {
        var problems = new java.util.ArrayList<String>();
        var compared = 0;
        for (var name : FuzzRegressionTest.CLASSES) {
            var fuzzClass = Class.forName(name);
            var method = fuzzClass.getDeclaredMethod("seeds");
            method.setAccessible(true);
            var seeds = (FuzzSeeds) method.invoke(null);
            for (var target : seeds.seeds().entrySet()) {
                var directory = FuzzTargets.seeds(fuzzClass, target.getKey());
                for (var seed : target.getValue().entrySet()) {
                    var file = directory.resolve(seed.getKey());
                    compared++;
                    if (!Files.isRegularFile(file)) {
                        problems.add(fuzzClass.getSimpleName() + "." + target.getKey() + "/" + seed.getKey()
                                + " is declared but not committed");
                    } else if (!java.util.Arrays.equals(Files.readAllBytes(file), seed.getValue())) {
                        problems.add(fuzzClass.getSimpleName() + "." + target.getKey() + "/" + seed.getKey()
                                + " differs from the bytes seeds() declares");
                    }
                }
            }
        }
        var total = compared;
        org.junit.jupiter.api.Assertions.assertTrue(total > 0, "no seed was declared");
        org.junit.jupiter.api.Assertions.assertTrue(problems.isEmpty(), () -> problems.size() + " of " + total
                + " seeds; run FuzzSeedWriter with -Dparley.fuzz.writeSeeds=true:\n" + String.join("\n", problems));
    }
}
