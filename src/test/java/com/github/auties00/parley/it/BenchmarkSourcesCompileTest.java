package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.ToolProvider;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Compiles the benchmarks of `jmh/` against the library under test, so a change to the library that breaks them
/// fails the change itself rather than only the CI benchmark job, whose allocation gate then measures nothing.
@DisplayName("The JMH benchmark sources")
class BenchmarkSourcesCompileTest {
    private static final Path SOURCES = Path.of("jmh", "src", "main", "java");

    @Test
    @DisplayName("compile against the library")
    void compile() throws IOException {
        List<Path> files;
        try (var walk = Files.walk(SOURCES)) {
            files = walk.filter(path -> path.toString().endsWith(".java")).sorted().toList();
        }
        assertFalse(files.isEmpty(), "benchmark sources under " + SOURCES);
        var classPath = Stream.of(System.getProperty("jdk.module.path"), System.getProperty("java.class.path"))
                .filter(path -> path != null && !path.isEmpty())
                .collect(Collectors.joining(File.pathSeparator));
        var output = Files.createTempDirectory("parley-jmh");
        try {
            var compiler = ToolProvider.getSystemJavaCompiler();
            var diagnostics = new DiagnosticCollector<JavaFileObject>();
            try (var manager = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
                var options = List.of("-proc:none", "-implicit:none", "-nowarn", "-d", output.toString(),
                        "--add-modules", "jdk.incubator.vector", "-classpath", classPath);
                var success = compiler.getTask(null, manager, diagnostics, options, null,
                        manager.getJavaFileObjectsFromPaths(files)).call();
                var errors = diagnostics.getDiagnostics().stream()
                        .filter(diagnostic -> diagnostic.getKind() == Diagnostic.Kind.ERROR)
                        .map(diagnostic -> diagnostic.getSource() == null ? diagnostic.getMessage(null)
                                : Path.of(diagnostic.getSource().toUri()).getFileName() + ":"
                                + diagnostic.getLineNumber() + ": " + diagnostic.getMessage(null))
                        .toList();
                assertEquals(List.of(), errors);
                assertTrue(success);
            }
        } finally {
            try (var leftovers = Files.walk(output)) {
                leftovers.sorted(Comparator.reverseOrder()).map(Path::toFile).forEach(File::delete);
            }
        }
    }

    @Test
    @DisplayName("use the JMH version the suite compiles them with")
    void sameJmh() throws IOException {
        var version = Pattern.compile("<jmh\\.version>([^<]+)</jmh\\.version>");
        var library = version.matcher(Files.readString(Path.of("pom.xml")));
        var benchmarks = version.matcher(Files.readString(Path.of("jmh", "pom.xml")));
        assertTrue(library.find() && benchmarks.find(), "both POMs name jmh.version");
        assertEquals(benchmarks.group(1), library.group(1));
    }
}
