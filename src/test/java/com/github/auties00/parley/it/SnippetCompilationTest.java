package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.io.StringWriter;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Compiles every `{@snippet lang = java}` example of the main sources against the library.
///
/// Each example is compiled as the body of a method (or, when it declares types or methods, as the body of a class)
/// that imports every package of the library and the common JDK ones. The names an example takes as given, such as
/// a `transport` or an `encoder`, stay undeclared: the only failures accepted are unresolved variables and
/// unqualified methods, and javac checks nothing further on an expression built on one. Every other error, a renamed
/// type, factory, constructor or method, or a wrong argument, fails the example. javac runs its flow analysis even
/// after those accepted errors (`-XDshould-stop.ifError=FLOW`; by default it stops after attribution), so a checked
/// exception an example leaves unhandled, such as one thrown inside a `Runnable`, fails it too.
@DisplayName("documentation snippet compilation")
class SnippetCompilationTest {
    /// The root of the main sources, relative to the project directory the tests run in.
    private static final Path MAIN = Path.of("src", "main", "java");
    /// The start of a Java snippet in a Markdown comment.
    private static final String START = "{@snippet lang = java :";
    /// The class each example is compiled in.
    private static final String WRAPPER = "Example";
    /// The JDK packages an example may use without importing them.
    private static final List<String> JDK_PACKAGES = List.of("java.io", "java.net", "java.nio", "java.nio.file",
            "java.nio.charset", "java.security", "java.security.cert", "java.time", "java.util",
            "java.util.concurrent", "java.util.function", "java.util.stream");

    /// The declarations of the application types and values an example names, by example: each stands in for one of
    /// the application's own, never for one of the library. A value whose type matters is declared, since javac
    /// gives an unresolved name no type, and the flow analysis then finds no exception the calls on it throw.
    private static final java.util.Map<String, String> ASSUMED_DECLARATIONS = java.util.Map.of(
            "com/github/auties00/parley/event/EventSource.java#0",
            "sealed interface TrackEvent { record Muted() implements TrackEvent { } }",
            "com/github/auties00/parley/jitter/VideoFrameAssembler.java#0",
            "FeedbackSink feedbackSink;");
    /// The errors javac raises on a `switch` whose selector is an unresolved name, which an example takes as given.
    private static final List<String> ERRONEOUS_SELECTOR = List.of("duplicate unconditional pattern",
            "switch has both an unconditional pattern and a default label");

    /// One example: the file it documents and its lines.
    record Snippet(Path file, int index, List<String> lines) {
        String name() {
            return MAIN.relativize(file).toString().replace('\\', '/') + "#" + index;
        }
    }

    /// {@return every Java snippet of the main sources}
    static List<Snippet> snippets() throws IOException {
        var result = new ArrayList<Snippet>();
        try (var files = Files.walk(MAIN)) {
            for (var file : files.filter(path -> path.toString().endsWith(".java")).sorted().toList()) {
                var lines = Files.readAllLines(file);
                var index = 0;
                for (var i = 0; i < lines.size(); i++) {
                    var text = lines.get(i).strip();
                    if (!text.startsWith("///") || !text.contains(START)) {
                        continue;
                    }
                    var body = new ArrayList<String>();
                    var depth = 1;
                    for (var j = i + 1; j < lines.size(); j++) {
                        var line = lines.get(j).strip();
                        if (!line.startsWith("///")) {
                            break;
                        }
                        line = line.substring(3);
                        for (var character : line.toCharArray()) {
                            depth += character == '{' ? 1 : character == '}' ? -1 : 0;
                        }
                        if (depth == 0) {
                            break;
                        }
                        body.add(line);
                    }
                    result.add(new Snippet(file, index++, body));
                }
            }
        }
        return result;
    }

    /// {@return the packages of the library, from its compiled classes}
    private static List<String> packages(Path classes) throws IOException {
        var result = new TreeSet<String>();
        try (var files = Files.walk(classes)) {
            files.filter(path -> path.toString().endsWith(".class")).forEach(path -> {
                var parent = classes.relativize(path.getParent()).toString().replace(path.getFileSystem()
                        .getSeparator(), ".");
                if (!parent.isEmpty()) {
                    result.add(parent);
                }
            });
        }
        return List.copyOf(result);
    }

    /// {@return the path of the directory or jar a class was loaded from}
    private static Path location(Class<?> type) throws URISyntaxException {
        return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
    }

    /// {@return whether a snippet declares types or methods, so it compiles as a class body}
    private static boolean declaresMembers(List<String> lines) {
        var member = Pattern.compile("^\\s*(public |private |protected |static |final |abstract )*"
                + "(class|record|interface|enum|void|[A-Z][\\w<>,\\[\\] ?]*\\s+\\w+\\s*\\()\\b.*");
        return lines.stream().anyMatch(line -> member.matcher(line).matches() && !line.strip().startsWith("return")
                && !line.contains("=") && !line.strip().startsWith("new "));
    }

    /// {@return the source of the class an example is compiled in}
    private static String source(Snippet snippet, List<String> packages) {
        var builder = new StringBuilder();
        for (var name : packages) {
            builder.append("import ").append(name).append(".*;\n");
        }
        for (var name : JDK_PACKAGES) {
            builder.append("import ").append(name).append(".*;\n");
        }
        var body = String.join("\n", snippet.lines());
        builder.append("@SuppressWarnings(\"all\")\nclass ").append(WRAPPER).append(" {\n");
        builder.append(ASSUMED_DECLARATIONS.getOrDefault(snippet.name(), "")).append("\n");
        if (declaresMembers(snippet.lines())) {
            builder.append(body).append("\n");
        } else {
            builder.append("void example() throws Exception {\n").append(body).append("\n}\n");
        }
        return builder.append("}\n").toString();
    }

    /// {@return whether a diagnostic is a name the example takes as given}
    private static boolean assumed(Diagnostic<? extends JavaFileObject> diagnostic) {
        var code = diagnostic.getCode();
        if (!code.startsWith("compiler.err.cant.resolve")) {
            return false;
        }
        var message = diagnostic.getMessage(Locale.ROOT);
        return message.contains("symbol:   variable ") || message.contains("symbol: variable ")
                || (message.contains("symbol:   method ") || message.contains("symbol: method "))
                && message.contains("location: class " + WRAPPER);
    }

    @TestFactory
    @DisplayName("compiles each example, leaving only the names it takes as given unresolved")
    Stream<DynamicTest> compiles() throws Exception {
        var classes = location(PeerConnection.class);
        var packages = packages(classes);
        var classPath = String.join(java.io.File.pathSeparator, classes.toString(),
                location(com.github.auties00.srtp.SrtpCryptoSuite.class).toString(),
                location(com.github.auties00.sctp.SctpSocket.class).toString());
        return snippets().stream().map(snippet -> DynamicTest.dynamicTest(snippet.name(), () -> {
            var compiler = ToolProvider.getSystemJavaCompiler();
            var diagnostics = new DiagnosticCollector<JavaFileObject>();
            var code = source(snippet, packages);
            var file = new SimpleJavaFileObject(URI.create("string:///" + WRAPPER + ".java"),
                    JavaFileObject.Kind.SOURCE) {
                @Override
                public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                    return code;
                }
            };
            var output = Files.createTempDirectory("snippet");
            try {
                compiler.getTask(new StringWriter(), null, diagnostics, List.of("-proc:none",
                        "-XDshould-stop.ifError=FLOW", "-d", output.toString(), "--class-path", classPath, "--add-modules", "jdk.incubator.vector"), null,
                        List.of(file)).call();
            } finally {
                try (var walk = Files.walk(output)) {
                    walk.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
                }
            }
            var assumes = diagnostics.getDiagnostics().stream().anyMatch(SnippetCompilationTest::assumed);
            var errors = diagnostics.getDiagnostics().stream()
                    .filter(diagnostic -> diagnostic.getKind() == Diagnostic.Kind.ERROR && !assumed(diagnostic))
                    .filter(diagnostic -> !assumes || ERRONEOUS_SELECTOR.stream()
                            .noneMatch(diagnostic.getMessage(Locale.ROOT)::contains))
                    .map(diagnostic -> "line " + (diagnostic.getLineNumber() - packages.size()
                            - JDK_PACKAGES.size() - 3) + ": " + diagnostic.getMessage(Locale.ROOT))
                    .toList();
            assertEquals(List.of(), errors, snippet.name() + "\n" + String.join("\n", snippet.lines()));
        }));
    }

    @Test
    @DisplayName("finds every example of the main sources")
    void findsAll() throws IOException {
        var count = 0;
        try (var files = Files.walk(MAIN)) {
            for (var file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                count += (int) Files.readAllLines(file).stream().filter(line -> line.strip().startsWith("///")
                        && line.contains(START)).count();
            }
        }
        assertTrue(count > 0);
        assertEquals(count, snippets().size());
    }
}
