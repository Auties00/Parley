package com.github.auties00.parley.harness.sdp.tap;

import com.sun.tools.attach.VirtualMachine;

import java.io.IOException;
import java.io.OutputStream;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassHierarchyResolver;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.MethodModel;
import java.lang.classfile.MethodTransform;
import java.lang.classfile.Opcode;
import java.lang.classfile.instruction.ReturnInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.AccessFlag;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.jar.Attributes;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

/// Installs the SDP tap into the running test JVM, as the lock-order checker installs itself: it attaches to its own
/// process, loads itself as an agent, and rewrites the methods through which Parley writes SDP so that each hands
/// what it returns to [SdpTap#emitted(Object, Object, String)]:
///
/// - `PeerConnection.createOffer` and `createAnswer`: the descriptions a connection creates;
/// - `IceCandidate.toSdp`: every candidate, trickled or written into a description;
/// - `SdpAttribute.toLine`, `Origin.toLine` and `Bandwidth.toLine`: every line a typed record writes.
///
/// After installing, it loads every target class and checks that exactly the methods of [#EXPECTED] were rewritten,
/// so a target renamed, given another return type or joined by an overload the tap does not know makes the
/// installation fail (in CI the class fails; locally it is a rejected case of the tap's account), never a tap that
/// silently checks nothing.
///
/// `-Dparley.sdptap=false` leaves the classes as they are.
public final class SdpTapAgent {
    /// The rewritten methods: class, method name, and the source name the tap records.
    private static final Map<String, Map<String, String>> TARGETS = Map.of(
            "com/github/auties00/parley/peer/PeerConnection", Map.of("createOffer", "PeerConnection.createOffer",
                    "createAnswer", "PeerConnection.createAnswer"),
            "com/github/auties00/parley/ice/IceCandidate", Map.of("toSdp", "IceCandidate.toSdp"),
            "com/github/auties00/parley/sdp/SdpAttribute", Map.of("toLine", "SdpAttribute.toLine"),
            "com/github/auties00/parley/sdp/Origin", Map.of("toLine", "Origin.toLine"),
            "com/github/auties00/parley/sdp/Bandwidth", Map.of("toLine", "Bandwidth.toLine"));

    /// The methods the tap must rewrite, as class, name and descriptor: every method of [#TARGETS] that returns what
    /// the tap checks. Written out, not derived from the classes, so a change of the classes shows as a difference.
    static final Set<String> EXPECTED = Set.of(
            "com/github/auties00/parley/peer/PeerConnection.createOffer()Lcom/github/auties00/parley/peer/JsepDescription;",
            "com/github/auties00/parley/peer/PeerConnection.createOffer(Lcom/github/auties00/parley/peer/OfferOptions;)"
                    + "Lcom/github/auties00/parley/peer/JsepDescription;",
            "com/github/auties00/parley/peer/PeerConnection.createAnswer()Lcom/github/auties00/parley/peer/JsepDescription;",
            "com/github/auties00/parley/ice/IceCandidate.toSdp()Ljava/lang/String;",
            "com/github/auties00/parley/sdp/SdpAttribute.toLine()Lcom/github/auties00/parley/sdp/SdpLine;",
            "com/github/auties00/parley/sdp/Origin.toLine()Lcom/github/auties00/parley/sdp/SdpLine;",
            "com/github/auties00/parley/sdp/Bandwidth.toLine()Lcom/github/auties00/parley/sdp/SdpLine;");

    private static final ClassDesc TAP = ClassDesc.of(SdpTap.class.getName());
    private static final MethodTypeDesc EMITTED = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_Object,
            ConstantDescs.CD_Object, ConstantDescs.CD_String);

    private static volatile Instrumentation instrumentation;
    private static String status;
    private static final AtomicInteger METHODS = new AtomicInteger();
    /// The methods rewritten so far, in the form of [#EXPECTED].
    private static final Set<String> REWRITTEN = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private static final List<String> FAILURES = new CopyOnWriteArrayList<>();

    private SdpTapAgent() {
    }

    /// Receives the instrumentation when the agent is loaded.
    public static void agentmain(String arguments, Instrumentation instrumentation) {
        SdpTapAgent.instrumentation = instrumentation;
    }

    /// Installs the tap once per JVM.
    ///
    /// @return `null` when it is installed or turned off, else why it could not be
    public static synchronized String install() {
        if (status != null) {
            return status.isEmpty() ? null : status;
        }
        if (!SdpTap.enabled()) {
            status = "";
            return null;
        }
        try {
            var jar = writeAgentJar();
            var machine = VirtualMachine.attach(String.valueOf(ProcessHandle.current().pid()));
            try {
                machine.loadAgent(jar.toAbsolutePath().toString());
            } finally {
                machine.detach();
            }
            var current = instrumentation;
            if (current == null) {
                return status = "the SDP tap agent loaded without receiving the instrumentation";
            }
            current.addTransformer(new Transformer(), true);
            var loaded = new ArrayList<Class<?>>();
            for (var type : current.getAllLoadedClasses()) {
                if (TARGETS.containsKey(type.getName().replace('.', '/')) && current.isModifiableClass(type)) {
                    loaded.add(type);
                }
            }
            for (var type : loaded) {
                current.retransformClasses(type);
            }
            // a target not loaded yet is rewritten as it loads; load them all, so the check below sees every one
            for (var name : TARGETS.keySet()) {
                Class.forName(name.replace('/', '.'), false, SdpTapAgent.class.getClassLoader());
            }
            status = FAILURES.isEmpty() ? verifyRewritten(REWRITTEN) : "methods not rewritten: " + FAILURES;
            return status.isEmpty() ? null : status;
        } catch (Exception | LinkageError exception) {
            return status = "the SDP tap could not be installed: " + exception;
        }
    }

    /// {@return the methods rewritten so far}
    public static int methodsRewritten() {
        return METHODS.get();
    }

    /// {@return the methods rewritten so far, in the form of [#EXPECTED]}
    static Set<String> rewritten() {
        return Set.copyOf(REWRITTEN);
    }

    /// {@return an empty text when `rewritten` is exactly [#EXPECTED], else which methods are missing or unexpected}
    static String verifyRewritten(Set<String> rewritten) {
        if (rewritten.equals(EXPECTED)) {
            return "";
        }
        var missing = new java.util.TreeSet<>(EXPECTED);
        missing.removeAll(rewritten);
        var unexpected = new java.util.TreeSet<>(rewritten);
        unexpected.removeAll(EXPECTED);
        return "the SDP tap rewrote " + rewritten.size() + " methods, not the " + EXPECTED.size() + " it targets; "
                + "missing " + missing + ", unexpected " + unexpected;
    }

    /// {@return `bytes` rewritten as the tap rewrites the class `internalName`, or `null` if it is not a target}
    static byte[] rewrite(String internalName, byte[] bytes) {
        var methods = TARGETS.get(internalName);
        if (methods == null) {
            return null;
        }
        var model = ClassFile.of().parse(bytes);
        var resolver = ClassHierarchyResolver.ofResourceParsing(ClassLoader.getSystemClassLoader())
                .orElse(ClassHierarchyResolver.defaultResolver()).cached();
        return ClassFile.of(ClassFile.ClassHierarchyResolverOption.of(resolver)).transformClass(model, (builder, element) -> {
            if (element instanceof MethodModel method && methods.containsKey(method.methodName().stringValue())
                    && method.methodType().stringValue().endsWith(")" + returnType(method))
                    && method.code().isPresent()) {
                METHODS.incrementAndGet();
                REWRITTEN.add(internalName + "." + method.methodName().stringValue()
                        + method.methodType().stringValue());
                var source = methods.get(method.methodName().stringValue());
                var instance = !method.flags().has(AccessFlag.STATIC);
                builder.transformMethod(method, MethodTransform.transformingCode(new Returns(source, instance)));
            } else {
                builder.with(element);
            }
        });
    }

    /// {@return the return type descriptor a target method has: an object}
    private static String returnType(MethodModel method) {
        var type = method.methodType().stringValue();
        var close = type.indexOf(')');
        var result = type.substring(close + 1);
        return result.startsWith("L") ? result : "-";
    }

    /// The tap at every `areturn` of a method.
    private record Returns(String source, boolean instance) implements CodeTransform {
        @Override
        public void accept(CodeBuilder builder, CodeElement element) {
            if (element instanceof ReturnInstruction ret && ret.opcode() == Opcode.ARETURN) {
                builder.dup();
                if (instance) {
                    builder.aload(0);
                } else {
                    builder.aconst_null();
                }
                builder.ldc(source);
                builder.invokestatic(TAP, "emitted", EMITTED);
            }
            builder.with(element);
        }
    }

    private static final class Transformer implements ClassFileTransformer {
        private static final Set<String> NAMES = TARGETS.keySet();

        @Override
        public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                                ProtectionDomain protectionDomain, byte[] classfileBuffer) {
            if (className == null || !NAMES.contains(className)) {
                return null;
            }
            try {
                return rewrite(className, classfileBuffer);
            } catch (Throwable throwable) {
                FAILURES.add(className + ": " + throwable);
                return null;
            }
        }
    }

    private static Path writeAgentJar() throws IOException {
        var directory = Path.of(System.getProperty("basedir", System.getProperty("user.dir")), "target", "sdp-tap");
        Files.createDirectories(directory);
        var jar = directory.resolve("agent-" + ProcessHandle.current().pid() + ".jar");
        var manifest = new Manifest();
        var attributes = manifest.getMainAttributes();
        attributes.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        attributes.put(new Attributes.Name("Agent-Class"), SdpTapAgent.class.getName());
        attributes.put(new Attributes.Name("Can-Retransform-Classes"), "true");
        try (OutputStream output = Files.newOutputStream(jar); var stream = new JarOutputStream(output, manifest)) {
            stream.flush();
        }
        jar.toFile().deleteOnExit();
        return jar;
    }
}
