package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Compiles applications against the library the way their builds do, with `-Werror` and without `--release`
/// (`source`/`target` builds, many Gradle setups and IDE compilers), where javac warns about every incubating module
/// the resolved modules name, so any module the library's descriptor names fails such a build.
@DisplayName("A consumer compiled with -Werror")
class ConsumerCompileTest {
    private static final String CALL = """
            package my.app;

            import com.github.auties00.parley.peer.PeerConnection;

            public final class Call {
                public static void main(String[] args) {
                    try (var connection = PeerConnection.create()) {
                        System.out.println(connection.connectionState());
                    }
                }
            }
            """;

    private static String modulePath() {
        var path = System.getProperty("jdk.module.path");
        return path != null ? path : System.getProperty("java.class.path");
    }

    private static JavaFileObject source(String name, String text) {
        return new SimpleJavaFileObject(URI.create("string:///" + name), JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return text;
            }
        };
    }

    /// {@return the warnings and errors of compiling `sources` with `options` plus `-Werror -Xlint:all`}
    private static List<String> compile(List<JavaFileObject> sources, List<String> options) throws IOException {
        var output = Files.createTempDirectory("parley-consumer");
        try {
            var compiler = ToolProvider.getSystemJavaCompiler();
            var diagnostics = new DiagnosticCollector<JavaFileObject>();
            var all = new ArrayList<>(List.of("-Werror", "-Xlint:all", "-d", output.toString()));
            all.addAll(options);
            try (var files = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
                var success = compiler.getTask(null, files, diagnostics, all, null, sources).call();
                var problems = diagnostics.getDiagnostics().stream()
                        .filter(diagnostic -> diagnostic.getKind() != Diagnostic.Kind.NOTE)
                        .map(diagnostic -> diagnostic.getKind() + ": " + diagnostic.getMessage(null))
                        .toList();
                assertTrue(success || !problems.isEmpty(), "a failed compilation reports why");
                return problems;
            }
        } finally {
            try (var leftovers = Files.walk(output)) {
                leftovers.sorted(Comparator.reverseOrder()).map(Path::toFile).forEach(java.io.File::delete);
            }
        }
    }

    @Test
    @DisplayName("compiles a modular application that requires the library")
    void modularApplication() throws IOException {
        var moduleInfo = source("module-info.java", "module my.app { requires com.github.auties00.parley; }");
        var problems = compile(List.of(moduleInfo, source("my/app/Call.java", CALL)),
                List.of("--module-path", modulePath()));
        assertEquals(List.of(), problems);
    }

    @Test
    @DisplayName("compiles a class-path application that adds the library's module")
    void classPathApplication() throws IOException {
        var problems = compile(List.of(source("my/app/Call.java", CALL)),
                List.of("--module-path", modulePath(), "--add-modules", "com.github.auties00.parley"));
        assertEquals(List.of(), problems);
    }
}
