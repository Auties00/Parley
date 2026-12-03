package com.github.auties00.parley.it;

import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.peer.Encoding;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.PeerConnection;
import com.github.auties00.parley.peer.PeerConnectionEvent;
import com.github.auties00.parley.peer.RemoteTrack;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.RtpReceiver;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.sun.management.HotSpotDiagnosticMXBean;
import com.sun.source.tree.ExpressionStatementTree;
import com.sun.source.tree.MethodInvocationTree;
import com.sun.source.tree.Tree;
import com.sun.source.tree.TryTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.TreePath;
import com.sun.source.util.TreePathScanner;
import com.sun.source.util.Trees;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import javax.lang.model.element.ExecutableElement;
import javax.lang.model.element.TypeElement;
import javax.lang.model.type.TypeKind;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// The Java blocks of the README. The complete programs (every block that declares a public class) compile against the
/// library, ignore the result of no `await` method that reports a timeout by returning `false`, and run to
/// completion in a JVM of its own; every other block (a module declaration, a type, a fragment of a method body)
/// compiles, a fragment inside a method whose parameters declare the variables it takes from its surroundings.
@DisplayName("README samples")
@Timeout(value = 120, unit = TimeUnit.SECONDS)
class ReadmeSamplesTest {
    private static final Pattern JAVA_BLOCK = Pattern.compile("```java\\R(.*?)```", Pattern.DOTALL);
    private static final Pattern PUBLIC_CLASS = Pattern.compile("public class (\\w+)");
    private static final Pattern PUBLIC_TYPE = Pattern.compile("public (?:class|record|interface|enum) (\\w+)");
    private static final Pattern MODULE = Pattern.compile("^module ([\\w.]+)");
    private static final String FRAGMENT_IMPORTS = """
            import com.github.auties00.parley.media.*;
            import com.github.auties00.parley.peer.*;
            import com.github.auties00.parley.stats.*;
            import java.nio.ByteBuffer;
            import java.util.*;
            """;

    /// The surroundings of each README fragment, keyed by a string that occurs in that fragment only: the members of
    /// the class the fragment is compiled in, then the parameter list of the method that holds it.
    private static final Map<String, List<String>> FRAGMENT_CONTEXTS = Map.of(
            "camera.events()", List.of("""
                    interface Encoder {
                        void forceKeyFrame();
                        void setBitrate(long bitsPerSecond);
                        void useCodec(Codec codec);
                        ByteBuffer nextFrame();
                        long rtpTimestamp();
                        boolean lastWasKeyFrame();
                        Codec codec();
                    }
                    """, "PeerConnection pc, Encoder encoder"),
            "Encoding.ofRid(\"h\")", List.of("", "PeerConnection pc, EncodedFrame high, EncodedFrame medium, EncodedFrame low"),
            "LocalTrack.forwarded(", List.of("", "RtpReceiver incoming, PeerConnection subscriber"),
            "pc.getStats()", List.of("", "PeerConnection pc"));

    /// A README program and the class it declares.
    private record Sample(String className, String source) {
    }

    /// {@return the README's complete programs}
    private static List<Sample> samples() throws IOException {
        var readme = Files.readString(Path.of("README.md"));
        var samples = new ArrayList<Sample>();
        var blocks = JAVA_BLOCK.matcher(readme);
        while (blocks.find()) {
            var source = blocks.group(1);
            var declaration = PUBLIC_CLASS.matcher(source);
            if (declaration.find()) {
                samples.add(new Sample(declaration.group(1), source));
            }
        }
        return samples;
    }

    /// {@return every README block that is not a complete program, as the compilation unit it compiles as}
    private static List<Sample> units() throws IOException {
        var readme = Files.readString(Path.of("README.md"));
        var units = new ArrayList<Sample>();
        var blocks = JAVA_BLOCK.matcher(readme);
        var fragments = 0;
        while (blocks.find()) {
            var source = blocks.group(1);
            if (PUBLIC_CLASS.matcher(source).find()) {
                continue;
            }
            var module = MODULE.matcher(source);
            var type = PUBLIC_TYPE.matcher(source);
            if (module.find()) {
                units.add(new Sample("module-info", source));
            } else if (type.find()) {
                units.add(new Sample(type.group(1), source));
            } else {
                var name = "Fragment" + ++fragments;
                var contexts = FRAGMENT_CONTEXTS.entrySet().stream()
                        .filter(entry -> source.contains(entry.getKey()))
                        .map(Map.Entry::getValue)
                        .toList();
                assertEquals(1, contexts.size(),
                        "one context declares the surroundings of the fragment" + System.lineSeparator() + source);
                var context = contexts.getFirst();
                var body = "class %s {%n%s%nvoid run(%s) throws Exception {%n%s%n}%n}%n"
                        .formatted(name, context.get(0), context.get(1), source);
                units.add(new Sample(name, FRAGMENT_IMPORTS + body));
            }
        }
        return units;
    }

    /// {@return the module path the tests run with, which holds the library and its dependencies}
    private static String modulePath() {
        var path = System.getProperty("jdk.module.path");
        return path != null ? path : System.getProperty("java.class.path");
    }

    /// Fails for every statement that calls an `await` method returning `boolean` and drops the result: such a
    /// method reports a timeout only through that result, so the next line runs as if the wait had succeeded.
    private static List<String> ignoredAwaits(JavacTask task, Iterable<? extends com.sun.source.tree.CompilationUnitTree> units) {
        var trees = Trees.instance(task);
        var problems = new ArrayList<String>();
        for (var unit : units) {
            new TreePathScanner<Void, Void>() {
                @Override
                public Void visitExpressionStatement(ExpressionStatementTree statement, Void unused) {
                    if (statement.getExpression() instanceof MethodInvocationTree invocation) {
                        var path = new TreePath(getCurrentPath(), invocation);
                        var type = trees.getTypeMirror(path);
                        var name = invocation.getMethodSelect().toString();
                        var method = name.substring(name.lastIndexOf('.') + 1);
                        if (type != null && type.getKind() == TypeKind.BOOLEAN && method.startsWith("await")) {
                            var line = unit.getLineMap().getLineNumber(trees.getSourcePositions()
                                    .getStartPosition(unit, statement));
                            problems.add("line " + line + ": the result of " + name + " is ignored");
                        }
                    }
                    return super.visitExpressionStatement(statement, unused);
                }
            }.scan(unit, null);
        }
        return problems;
    }

    /// The [RemoteTrack] methods that throw an [IllegalStateException] subclass when the track is in the wrong
    /// [mode][RemoteTrack#mode()]: a usage error that a block must not swallow as if a stream had stopped.
    private static final List<String> MODE_ACCESSORS = List.of("frames", "packets", "playout");

    /// Fails for every call of a [RemoteTrack] mode accessor inside a `try` whose `catch` takes an
    /// [IllegalStateException] (or a supertype): the accessor reports a receiver in the wrong mode that way, so such a
    /// block turns a wrong mode into a silent stop.
    private static List<String> swallowedModeErrors(JavacTask task, Iterable<? extends com.sun.source.tree.CompilationUnitTree> units) {
        var trees = Trees.instance(task);
        var elements = task.getElements();
        var types = task.getTypes();
        var illegalState = elements.getTypeElement(IllegalStateException.class.getName()).asType();
        var remoteTrack = RemoteTrack.class.getName();
        var problems = new ArrayList<String>();
        for (var unit : units) {
            new TreePathScanner<Void, Void>() {
                @Override
                public Void visitTry(TryTree tree, Void unused) {
                    var tolerant = tree.getCatches().stream().anyMatch(clause -> {
                        var type = trees.getTypeMirror(new TreePath(new TreePath(getCurrentPath(), clause),
                                clause.getParameter()));
                        return type != null && types.isSubtype(illegalState, type);
                    });
                    if (tolerant) {
                        var guarded = new ArrayList<Tree>(tree.getResources());
                        guarded.add(tree.getBlock());
                        for (var part : guarded) {
                            var partPath = new TreePath(getCurrentPath(), part);
                            new TreePathScanner<Void, Void>() {
                                @Override
                                public Void visitMethodInvocation(MethodInvocationTree invocation, Void ignored) {
                                    if (trees.getElement(getCurrentPath()) instanceof ExecutableElement method
                                            && method.getEnclosingElement() instanceof TypeElement owner
                                            && owner.getQualifiedName().contentEquals(remoteTrack)
                                            && MODE_ACCESSORS.contains(method.getSimpleName().toString())) {
                                        var line = unit.getLineMap().getLineNumber(trees.getSourcePositions()
                                                .getStartPosition(unit, invocation));
                                        problems.add("line " + line + ": " + invocation
                                                + " is inside a try that catches IllegalStateException");
                                    }
                                    return super.visitMethodInvocation(invocation, ignored);
                                }
                            }.scan(partPath, null);
                        }
                    }
                    return super.visitTry(tree, unused);
                }
            }.scan(unit, null);
        }
        return problems;
    }

    @TestFactory
    @DisplayName("compile, check every timed wait and run")
    Stream<DynamicTest> samplesRun() throws IOException {
        var samples = samples();
        assertTrue(samples.size() >= 2, "the README's quick start programs were found: " + samples.size());
        return samples.stream().map(sample -> DynamicTest.dynamicTest(sample.className(), () -> run(sample)));
    }

    @TestFactory
    @DisplayName("compile every other Java block")
    Stream<DynamicTest> blocksCompile() throws IOException {
        var units = units();
        assertTrue(units.size() >= 5, "the README's other Java blocks were found: " + units.size());
        return units.stream().map(unit -> DynamicTest.dynamicTest(unit.className(), () -> compile(unit)));
    }

    /// Runs the README's proxied `connectTls` against a tunnel that takes most of the budget and a server that never
    /// answers the handshake: [NetworkStack]'s contract gives the connection and the handshake one timeout together,
    /// so the call must fail near that timeout, not near the tunnel's delay plus a second full timeout. The first TLS
    /// engine of the JVM is created slowly, as a cold JVM loads the TLS classes (about 1.4 s on a loaded host), and that
    /// work cannot be cut short by the budget, so the driver creates it, and wraps a first `ClientHello`, before its
    /// clock starts: the margin over the budget then covers only the behaviour under test.
    @Test
    @DisplayName("the proxied connectTls sample keeps the connection and the handshake within one timeout")
    void proxiedConnectTlsKeepsItsBudget() throws Exception {
        var sample = units().stream()
                .filter(unit -> unit.className().equals("ProxiedNetworkStack"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("the README declares ProxiedNetworkStack"));
        var driver = new Sample("ProxiedTlsBudget", """
                import com.github.auties00.parley.net.NetworkStack;

                import java.io.IOException;
                import java.io.InterruptedIOException;
                import java.net.InetAddress;
                import java.net.InetSocketAddress;
                import java.net.ServerSocket;
                import java.net.Socket;
                import java.io.Serial;
                import java.nio.ByteBuffer;
                import java.security.NoSuchAlgorithmException;
                import java.security.Provider;
                import java.security.SecureRandom;
                import java.security.Security;
                import java.time.Duration;
                import java.util.List;
                import java.util.concurrent.CopyOnWriteArrayList;
                import java.util.concurrent.atomic.AtomicLong;
                import javax.net.ssl.KeyManager;
                import javax.net.ssl.SSLContext;
                import javax.net.ssl.SSLContextSpi;
                import javax.net.ssl.SSLEngine;
                import javax.net.ssl.SSLParameters;
                import javax.net.ssl.SSLServerSocketFactory;
                import javax.net.ssl.SSLSessionContext;
                import javax.net.ssl.SSLSocketFactory;
                import javax.net.ssl.TrustManager;

                public class ProxiedTlsBudget {
                    // The default TLS context, whose first engine takes as long as a cold JVM loading the TLS classes
                    private static final class SlowFirstEngineContext extends SSLContextSpi {
                        private final SSLContext delegate;
                        private final AtomicLong firstEngineDelay;

                        SlowFirstEngineContext(long firstEngineDelay) throws Exception {
                            this.delegate = SSLContext.getInstance("TLS");
                            delegate.init(null, null, null);
                            this.firstEngineDelay = new AtomicLong(firstEngineDelay);
                        }

                        @Override
                        protected void engineInit(KeyManager[] keys, TrustManager[] trust, SecureRandom random) {
                            throw new UnsupportedOperationException("the default context is initialized");
                        }

                        @Override
                        protected SSLSocketFactory engineGetSocketFactory() {
                            return delegate.getSocketFactory();
                        }

                        @Override
                        protected SSLServerSocketFactory engineGetServerSocketFactory() {
                            return delegate.getServerSocketFactory();
                        }

                        @Override
                        protected SSLEngine engineCreateSSLEngine() {
                            return delegate.createSSLEngine();
                        }

                        @Override
                        protected SSLEngine engineCreateSSLEngine(String host, int port) {
                            try {
                                Thread.sleep(firstEngineDelay.getAndSet(0));
                            } catch (InterruptedException exception) {
                                Thread.currentThread().interrupt();
                            }
                            return delegate.createSSLEngine(host, port);
                        }

                        @Override
                        protected SSLSessionContext engineGetServerSessionContext() {
                            return delegate.getServerSessionContext();
                        }

                        @Override
                        protected SSLSessionContext engineGetClientSessionContext() {
                            return delegate.getClientSessionContext();
                        }

                        @Override
                        protected SSLParameters engineGetDefaultSSLParameters() {
                            return delegate.getDefaultSSLParameters();
                        }

                        @Override
                        protected SSLParameters engineGetSupportedSSLParameters() {
                            return delegate.getSupportedSSLParameters();
                        }
                    }

                    private static final class SlowFirstEngineProvider extends Provider {
                        @Serial
                        private static final long serialVersionUID = 1L;

                        SlowFirstEngineProvider(long firstEngineDelay) {
                            super("SlowFirstEngine", "1", "a default TLS context whose first engine is slow");
                            putService(new Service(this, "SSLContext", "Default",
                                    SlowFirstEngineContext.class.getName(), null, null) {
                                @Override
                                public Object newInstance(Object parameter) throws NoSuchAlgorithmException {
                                    try {
                                        return new SlowFirstEngineContext(firstEngineDelay);
                                    } catch (Exception exception) {
                                        throw new NoSuchAlgorithmException(exception);
                                    }
                                }
                            });
                        }
                    }

                    public static void main(String[] args) throws Exception {
                        var timeout = Duration.ofMillis(Long.parseLong(args[0]));
                        var tunnelDelay = Long.parseLong(args[1]);
                        Security.insertProviderAt(new SlowFirstEngineProvider(Long.parseLong(args[2])), 1);
                        // A cold JVM's first engine and ClientHello load the TLS classes, work the budget cannot cut
                        // short: do it before the clock starts, so only the budget's own behaviour is measured
                        var warm = SSLContext.getDefault().createSSLEngine("localhost", 443);
                        warm.setUseClientMode(true);
                        var hello = warm.wrap(ByteBuffer.allocate(0),
                                ByteBuffer.allocate(warm.getSession().getPacketBufferSize()));
                        if (hello.bytesProduced() == 0) {
                            throw new IllegalStateException("the warm-up engine wrote no ClientHello");
                        }
                        var system = NetworkStack.system(Thread.ofVirtual().factory());
                        try (var server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
                            List<Socket> silent = new CopyOnWriteArrayList<>();
                            Thread.ofVirtual().start(() -> {
                                try {
                                    while (true) {
                                        silent.add(server.accept());
                                    }
                                } catch (IOException closed) {
                                    System.err.println("server closed");
                                }
                            });
                            ProxiedNetworkStack.Tunnel tunnel = (remote, budget) -> {
                                try {
                                    Thread.sleep(tunnelDelay);
                                } catch (InterruptedException exception) {
                                    throw new InterruptedIOException();
                                }
                                return system.connectTcp(remote, budget);
                            };
                            var stack = new ProxiedNetworkStack(system, tunnel);
                            var target = new InetSocketAddress(InetAddress.getLoopbackAddress(), server.getLocalPort());
                            var start = System.nanoTime();
                            try {
                                stack.connectTls(target, "localhost", timeout).close();
                                System.out.println("connected");
                                System.exit(2);
                            } catch (IOException expected) {
                                System.out.println((System.nanoTime() - start) / 1_000_000);
                            }
                        }
                    }
                }
                """);
        var output = Files.createTempDirectory("parley-readme-proxied");
        try {
            generate(output, List.of(sample, driver));
            // A 2 s budget and a tunnel that takes 1.5 s of it: the call fails after about 2 s; giving the handshake a
            // second full budget fails it after about 3.5 s. The first TLS engine takes 1.5 s more, before the clock
            var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
            var process = new ProcessBuilder(java, "--module-path", modulePath(),
                    "--add-modules", "com.github.auties00.parley", "-cp", output.toString(), driver.className(),
                    "2000", "1500", "1500")
                    .redirectOutput(output.resolve("output.txt").toFile())
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            if (!process.waitFor(60, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                fail("the proxied connectTls did not return: " + Files.readString(output.resolve("output.txt")));
            }
            var printed = Files.readString(output.resolve("output.txt")).strip();
            assertEquals(0, process.exitValue(), "the proxied connectTls fails at its timeout: " + printed);
            var elapsed = Long.parseLong(printed);
            assertTrue(elapsed >= 1500, "the tunnel's delay counts: " + elapsed + " ms");
            assertTrue(elapsed < 3000, "the connection and the handshake take at most the 2000 ms timeout: "
                    + elapsed + " ms");
        } finally {
            try (var leftovers = Files.walk(output)) {
                leftovers.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }

    /// Runs the README's SFU relay against a publisher that negotiated its simulcast layers and sends nothing, as one
    /// on hold or muted does: once the sample has closed the subscriber and the relay, neither of the threads it
    /// started may stay parked, the forwarding thread included, which no packet of the publisher will ever wake.
    /// The sample's threads are found in a JSON thread dump, which lists virtual threads, by the frames of the class
    /// the fragment compiles as.
    @Test
    @DisplayName("the SFU relay sample ends both of its threads when the relay stops, while the publisher is silent")
    void sfuRelayTeardownEndsBothThreads() throws Exception {
        var fragment = units().stream()
                .filter(unit -> unit.source().contains("LocalTrack.forwarded("))
                .findFirst()
                .orElseThrow(() -> new AssertionError("the README declares the SFU relay"));
        var output = Files.createTempDirectory("parley-readme-relay");
        try {
            generate(output, List.of(fragment));
            try (var loader = new URLClassLoader(new URL[]{output.toUri().toURL()}, getClass().getClassLoader());
                 var publisher = Loopback.peer();
                 var sfuIn = Loopback.peer(builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS));
                 var subscriber = Loopback.peer()) {
                publisher.pc.addTransceiver(LocalTrack.video("camera"), TransceiverInit.builder()
                        .direction(TransceiverDirection.SENDONLY)
                        .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("l")))
                        .build());
                Loopback.connect(publisher, sfuIn);
                var incoming = sfuIn.await(PeerConnectionEvent.Track.class, event -> true).receiver();
                var type = loader.loadClass(fragment.className());
                var constructor = type.getDeclaredConstructor();
                constructor.setAccessible(true);
                var run = type.getDeclaredMethod("run", RtpReceiver.class, PeerConnection.class);
                run.setAccessible(true);
                run.invoke(constructor.newInstance(), incoming, subscriber.pc);
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                var parked = sampleThreads(output, fragment.className());
                while (!parked.isEmpty() && System.nanoTime() < deadline) {
                    Thread.sleep(50);
                    parked = sampleThreads(output, fragment.className());
                }
                assertEquals(List.of(), parked,
                        "a thread of the sample outlives the relay while the publisher sends nothing");
            }
        } finally {
            try (var leftovers = Files.walk(output)) {
                leftovers.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }

    /// {@return the frames of `className` that live threads run, from a JSON thread dump written under `directory`;
    /// empty when no thread runs its code}
    private static List<String> sampleThreads(Path directory, String className) throws IOException {
        var dump = directory.resolve("threads-" + System.nanoTime() + ".json").toAbsolutePath();
        ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class)
                .dumpThreads(dump.toString(), HotSpotDiagnosticMXBean.ThreadDumpFormat.JSON);
        var frames = Files.readAllLines(dump).stream()
                .map(String::strip)
                .filter(line -> line.startsWith("\"" + className + "."))
                .toList();
        Files.delete(dump);
        return frames;
    }

    /// Compiles blocks together against the library, without warnings, into `output`.
    private static void generate(Path output, List<Sample> units) throws IOException {
        var compiler = ToolProvider.getSystemJavaCompiler();
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        var files = units.stream()
                .map(unit -> (JavaFileObject) new SimpleJavaFileObject(
                        URI.create("string:///" + unit.className() + ".java"), JavaFileObject.Kind.SOURCE) {
                    @Override
                    public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                        return unit.source();
                    }
                })
                .toList();
        var options = List.of("--release", "26", "-Xlint:all", "-Werror", "-d", output.toString(),
                "--module-path", modulePath(), "--add-modules", "com.github.auties00.parley");
        try (var manager = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            var compiled = compiler.getTask(null, manager, diagnostics, options, null, files).call();
            var errors = diagnostics.getDiagnostics().stream()
                    .filter(diagnostic -> diagnostic.getKind() != Diagnostic.Kind.NOTE)
                    .map(diagnostic -> diagnostic.getLineNumber() + ": " + diagnostic.getMessage(null))
                    .toList();
            assertEquals(List.of(), errors, "the blocks compile without warnings");
            assertTrue(compiled, "the blocks compile");
        }
    }

    /// Compiles a block on its own against the library, without warnings and without an ignored timed wait.
    private static void compile(Sample unit) throws IOException {
        var output = Files.createTempDirectory("parley-readme-" + unit.className());
        var compiler = ToolProvider.getSystemJavaCompiler();
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        var file = new SimpleJavaFileObject(URI.create("string:///" + unit.className() + ".java"),
                JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return unit.source();
            }
        };
        var options = List.of("--release", "26", "-Xlint:all", "-Werror", "-d", output.toString(),
                "--module-path", modulePath(), "--add-modules", "com.github.auties00.parley");
        try (var files = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            var task = (JavacTask) compiler.getTask(null, files, diagnostics, options, null, List.of(file));
            var units = task.parse();
            task.analyze();
            var errors = diagnostics.getDiagnostics().stream()
                    .filter(diagnostic -> diagnostic.getKind() != Diagnostic.Kind.NOTE)
                    .map(diagnostic -> diagnostic.getLineNumber() + ": " + diagnostic.getMessage(null))
                    .toList();
            assertEquals(List.of(), errors,
                    unit.className() + " compiles without warnings" + System.lineSeparator() + unit.source());
            assertEquals(List.of(), ignoredAwaits(task, units), unit.className() + " checks every timed wait");
            assertEquals(List.of(), swallowedModeErrors(task, units),
                    unit.className() + " does not take a receiver in the wrong mode for a stopped stream");
        } finally {
            try (var leftovers = Files.walk(output)) {
                leftovers.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }

    private static void run(Sample sample) throws Exception {
        var output = Files.createTempDirectory("parley-readme-" + sample.className());
        var compiler = ToolProvider.getSystemJavaCompiler();
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        var file = new SimpleJavaFileObject(URI.create("string:///" + sample.className() + ".java"),
                JavaFileObject.Kind.SOURCE) {
            @Override
            public CharSequence getCharContent(boolean ignoreEncodingErrors) {
                return sample.source();
            }
        };
        var options = List.of("--release", "26", "-Xlint:all", "-Werror", "-d", output.toString(),
                "--module-path", modulePath(), "--add-modules", "com.github.auties00.parley");
        try (var files = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            var task = (JavacTask) compiler.getTask(null, files, diagnostics, options, null, List.of(file));
            var units = task.parse();
            task.analyze();
            var errors = diagnostics.getDiagnostics().stream()
                    .filter(diagnostic -> diagnostic.getKind() != Diagnostic.Kind.NOTE)
                    .map(diagnostic -> diagnostic.getLineNumber() + ": " + diagnostic.getMessage(null))
                    .toList();
            assertEquals(List.of(), errors, sample.className() + " compiles without warnings");
            assertEquals(List.of(), ignoredAwaits(task, units), sample.className() + " checks every timed wait");
            task.generate();
        }

        var java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var process = new ProcessBuilder(java, "--module-path", modulePath(),
                "--add-modules", "com.github.auties00.parley", "-Dsun.net.useExclusiveBind=false",
                "-cp", output.toString(), sample.className())
                .redirectErrorStream(true)
                .redirectOutput(output.resolve("output.txt").toFile())
                .start();
        if (!process.waitFor(90, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail(sample.className() + " did not finish: " + Files.readString(output.resolve("output.txt")));
        }
        var printed = Files.readString(output.resolve("output.txt"));
        assertEquals(0, process.exitValue(), sample.className() + " failed: " + printed);
        assertTrue(printed.lines().findAny().isPresent(), sample.className() + " printed what it received");
        try (var leftovers = Files.walk(output)) {
            leftovers.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
        }
    }
}
