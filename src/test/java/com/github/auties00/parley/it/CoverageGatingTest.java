package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the `coverage` profile of the POM gates every package of the library on a floor of its own, so
/// deleting the tests of one package fails the build instead of disappearing into the whole-library average.
@DisplayName("coverage gating")
class CoverageGatingTest {
    private static final Path MAIN = Path.of("src", "main", "java");
    private static final Pattern PACKAGE_RULE = Pattern.compile(
            "<element>PACKAGE</element>\\s*<includes>(.*?)</includes>", Pattern.DOTALL);
    private static final Pattern INCLUDE = Pattern.compile("<include>([\\w.]+)</include>");

    @Test
    @DisplayName("every package of the main sources has a floor in the coverage profile")
    void everyPackageGated() throws IOException {
        var pom = Files.readString(Path.of("pom.xml"));
        var start = pom.indexOf("<id>coverage</id>");
        assertTrue(start >= 0, "the POM has a coverage profile");
        var end = pom.indexOf("</profile>", start);
        var profile = pom.substring(start, end);
        var gated = new TreeSet<String>();
        var rules = PACKAGE_RULE.matcher(profile);
        while (rules.find()) {
            var includes = INCLUDE.matcher(rules.group(1));
            while (includes.find()) {
                gated.add(includes.group(1));
            }
        }
        Set<String> packages;
        try (Stream<Path> files = Files.walk(MAIN)) {
            packages = files.filter(file -> file.toString().endsWith(".java"))
                    .filter(file -> !file.getFileName().toString().equals("package-info.java"))
                    .filter(file -> !file.getFileName().toString().equals("module-info.java"))
                    .map(file -> MAIN.relativize(file.getParent()).toString().replace('\\', '.').replace('/', '.'))
                    .collect(Collectors.toCollection(TreeSet::new));
        }
        var ungated = new TreeSet<>(packages);
        ungated.removeAll(gated);
        assertEquals(Set.of(), ungated, "packages with no coverage floor of their own");
    }
}
