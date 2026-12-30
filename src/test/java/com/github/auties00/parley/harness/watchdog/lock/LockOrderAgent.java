package com.github.auties00.parley.harness.watchdog.lock;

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

/// Installs the lock-order checker into the running test JVM: it attaches to its own process, loads itself as an
/// agent, and rewrites Parley's main classes, those loaded already and those loaded later, with
/// [LockOrderTransformer].
///
/// The tests run on the class path, so the agent needs no jar of its own classes: the jar it loads holds only a
/// manifest naming this class, which the system class loader finds in the test classes. Self-attach needs the JVM
/// options `-Djdk.attach.allowAttachSelf=true` and `-XX:+EnableDynamicAgentLoading`, which the POM's `argLine`s pass.
/// `-Dparley.lockorder=false` leaves the classes as they are.
public final class LockOrderAgent {
    /// The main class whose code source names the classes to rewrite.
    private static final String ANCHOR = "com.github.auties00.parley.peer.PeerConnection";

    /// What the installation did.
    ///
    /// @param enabled whether the checker was asked for
    /// @param failure why it could not be installed, or `null`
    /// @param location the code source of the rewritten classes
    /// @param retransformed the classes loaded before the installation and rewritten by it
    public record Status(boolean enabled, String failure, String location, int retransformed) {
    }

    private static volatile Instrumentation instrumentation;
    private static Status status;
    private static LockOrderTransformer transformer;

    private LockOrderAgent() {
    }

    /// Receives the instrumentation when the agent is loaded.
    public static void agentmain(String arguments, Instrumentation instrumentation) {
        LockOrderAgent.instrumentation = instrumentation;
    }

    /// Installs the checker once per JVM and returns what it did.
    public static synchronized Status install() {
        if (status != null) {
            return status;
        }
        if (!Boolean.parseBoolean(System.getProperty("parley.lockorder", "true"))) {
            return status = new Status(false, null, null, 0);
        }
        String location = null;
        try {
            location = Class.forName(ANCHOR).getProtectionDomain().getCodeSource().getLocation().toString();
            var jar = writeAgentJar();
            var machine = VirtualMachine.attach(String.valueOf(ProcessHandle.current().pid()));
            try {
                machine.loadAgent(jar.toAbsolutePath().toString());
            } finally {
                machine.detach();
            }
            var instrumentation = LockOrderAgent.instrumentation;
            if (instrumentation == null) {
                return status = new Status(true, "the agent loaded without receiving the instrumentation", location, 0);
            }
            LockOrder.mainLocation(location);
            transformer = new LockOrderTransformer(location);
            instrumentation.addTransformer(transformer, true);
            var loaded = new ArrayList<Class<?>>();
            for (var type : instrumentation.getAllLoadedClasses()) {
                if (instrumentation.isModifiableClass(type) && type.getProtectionDomain().getCodeSource() != null
                        && type.getProtectionDomain().getCodeSource().getLocation() != null
                        && location.equals(type.getProtectionDomain().getCodeSource().getLocation().toString())) {
                    loaded.add(type);
                }
            }
            for (var type : loaded) {
                instrumentation.retransformClasses(type);
            }
            var failures = transformer.failures();
            return status = new Status(true, failures.isEmpty() ? null : "classes not rewritten: " + failures,
                    location, loaded.size());
        } catch (Exception | LinkageError exception) {
            return status = new Status(true, "the lock-order agent could not be installed: " + exception, location, 0);
        }
    }

    /// {@return the classes rewritten so far, 0 when the checker is not installed}
    public static synchronized int classesRewritten() {
        return transformer == null ? 0 : transformer.classes();
    }

    /// {@return the lock acquisitions and releases rewritten so far, 0 when the checker is not installed}
    public static synchronized int sitesRewritten() {
        return transformer == null ? 0 : transformer.sites();
    }

    /// {@return the classes the transformer failed on, with the reason}
    public static synchronized List<String> failures() {
        return transformer == null ? List.of() : transformer.failures();
    }

    /// {@return `bytes`, a class file, rewritten as the agent rewrites Parley's classes, or `null` if it takes no lock}
    public static byte[] rewrite(byte[] bytes, ClassLoader loader) {
        return new LockOrderTransformer("").instrument(bytes, loader);
    }

    private static Path writeAgentJar() throws IOException {
        var directory = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target", "lock-order");
        Files.createDirectories(directory);
        var jar = directory.resolve("agent-" + ProcessHandle.current().pid() + ".jar");
        var manifest = new Manifest();
        var attributes = manifest.getMainAttributes();
        attributes.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        attributes.put(new Attributes.Name("Agent-Class"), LockOrderAgent.class.getName());
        attributes.put(new Attributes.Name("Can-Retransform-Classes"), "true");
        attributes.put(new Attributes.Name("Can-Redefine-Classes"), "true");
        try (OutputStream output = Files.newOutputStream(jar); var stream = new JarOutputStream(output, manifest)) {
            stream.flush();
        }
        jar.toFile().deleteOnExit();
        return jar;
    }
}
