package com.github.auties00.parley.harness.trace;

import com.sun.tools.attach.VirtualMachine;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.instrument.Instrumentation;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.Attributes;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

/// Installs [TraceRandomTransformer] into the running JVM: it attaches to its own process, loads itself as an agent,
/// and rewrites Parley's main classes, those loaded already and those loaded later.
///
/// As the lock-order agent of the watchdog does, it needs `-Djdk.attach.allowAttachSelf=true` and
/// `-XX:+EnableDynamicAgentLoading`, and the jar it loads holds only a manifest naming this class.
/// `-Dparley.trace.random=false` leaves the classes as they are, and every trace then runs unseeded.
///
/// A class whose static initializer ran before the installation keeps the generators it created, the JDK's own, so the
/// installation is made as early as it can be: when the JUnit launcher session opens ([TraceRandomInstaller]), before
/// any test initializes a Parley class, and otherwise by the first trace. Such classes make [Status#installed()] false.
public final class TraceRandomAgent {
    /// The main class whose code source names the classes to rewrite.
    private static final String ANCHOR = "com.github.auties00.parley.peer.PeerConnection";

    /// What the installation did.
    ///
    /// @param installed     whether every random call site of Parley's loaded classes is rewritten, and later ones
    ///                      will be
    /// @param failure       why it is not, or `null`
    /// @param retransformed the classes loaded before the installation and rewritten by it
    public record Status(boolean installed, String failure, int retransformed) {
    }

    private static volatile Instrumentation instrumentation;
    private static Status status;
    private static TraceRandomTransformer transformer;

    private TraceRandomAgent() {
    }

    /// Receives the instrumentation when the agent is loaded.
    ///
    /// @param arguments       unused
    /// @param instrumentation the JVM's instrumentation
    public static void agentmain(String arguments, Instrumentation instrumentation) {
        TraceRandomAgent.instrumentation = instrumentation;
    }

    /// Installs the rewrite once per JVM and returns what it did.
    ///
    /// @return the status
    public static synchronized Status install() {
        if (status != null) {
            return status;
        }
        if (!Boolean.parseBoolean(System.getProperty("parley.trace.random", "true"))) {
            return status = new Status(false, "-Dparley.trace.random=false", 0);
        }
        try {
            var location = Class.forName(ANCHOR).getProtectionDomain().getCodeSource().getLocation().toString();
            var jar = writeAgentJar();
            var machine = VirtualMachine.attach(String.valueOf(ProcessHandle.current().pid()));
            try {
                machine.loadAgent(jar.toAbsolutePath().toString());
            } finally {
                machine.detach();
            }
            var instrumentation = TraceRandomAgent.instrumentation;
            if (instrumentation == null) {
                return status = new Status(false, "the agent loaded without receiving the instrumentation", 0);
            }
            transformer = new TraceRandomTransformer(location);
            instrumentation.addTransformer(transformer, true);
            var loaded = new ArrayList<Class<?>>();
            for (var type : instrumentation.getAllLoadedClasses()) {
                var source = type.getProtectionDomain().getCodeSource();
                if (instrumentation.isModifiableClass(type) && source != null && source.getLocation() != null
                        && location.equals(source.getLocation().toString())) {
                    loaded.add(type);
                }
            }
            for (var type : loaded) {
                instrumentation.retransformClasses(type);
            }
            var failures = transformer.failures();
            var unrewritten = transformer.unrewritten();
            var stale = transformer.stale();
            String failure = null;
            if (!failures.isEmpty()) {
                failure = "classes not rewritten: " + failures;
            } else if (!unrewritten.isEmpty()) {
                failure = "random constructions not rewritten: " + unrewritten;
            } else if (!stale.isEmpty()) {
                failure = "classes initialized before the rewrite, whose static generators stay unseeded: " + stale
                        + " (the rewrite is installed when the launcher session opens, TraceRandomInstaller)";
            }
            return status = new Status(failure == null, failure, loaded.size());
        } catch (Exception | LinkageError exception) {
            return status = new Status(false, "the trace random agent could not be installed: " + exception, 0);
        }
    }

    /// {@return the sites rewritten so far, empty when the agent is not installed}
    public static synchronized List<String> rewritten() {
        return transformer == null ? List.of() : transformer.rewritten();
    }

    /// {@return the random constructions left unrewritten so far}
    public static synchronized List<String> unrewritten() {
        return transformer == null ? List.of() : transformer.unrewritten();
    }

    private static Path writeAgentJar() throws IOException {
        var directory = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target", "trace");
        Files.createDirectories(directory);
        var jar = directory.resolve("random-agent-" + ProcessHandle.current().pid() + ".jar");
        var manifest = new Manifest();
        var attributes = manifest.getMainAttributes();
        attributes.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        attributes.put(new Attributes.Name("Agent-Class"), TraceRandomAgent.class.getName());
        attributes.put(new Attributes.Name("Can-Retransform-Classes"), "true");
        attributes.put(new Attributes.Name("Can-Redefine-Classes"), "true");
        try (OutputStream output = Files.newOutputStream(jar); var stream = new JarOutputStream(output, manifest)) {
            stream.flush();
        }
        jar.toFile().deleteOnExit();
        return jar;
    }
}
