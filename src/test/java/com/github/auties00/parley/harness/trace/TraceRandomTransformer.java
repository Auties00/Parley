package com.github.auties00.parley.harness.trace;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassHierarchyResolver;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.MethodModel;
import java.lang.classfile.MethodTransform;
import java.lang.classfile.Opcode;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.NewObjectInstruction;
import java.lang.classfile.instruction.StackInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/// Rewrites the random call sites of Parley's main classes into calls of [TraceRandom], as [TraceRandom] describes:
///
/// | Call site | Becomes |
/// |---|---|
/// | `ThreadLocalRandom.current()` | `TraceRandom.current(site)`, and every `ThreadLocalRandom` instance method called in the class an interface call of [java.util.random.RandomGenerator] |
/// | `new SecureRandom()` | `TraceRandom.secure(site)` |
/// | `new SplittableRandom()` | `TraceRandom.splittable(site)` |
/// | `SecureRandom.getInstance(...)`, `SecureRandom.getInstanceStrong()` | the same call, its result wrapped by `TraceRandom.wrap(generator, site)` |
/// | `UUID.randomUUID()` | `TraceRandom.uuid(site)` |
///
/// A site is named `class.method#n`, `n` counting the rewritten sites of the method from 0, so its name, and the
/// stream a trace gives it, stay the same from build to build while the method does not change. A construction this
/// rewrite does not recognise (anything but `new`, `dup` and the no-argument constructor in a row) is left as it is
/// and listed in [#unrewritten()], which the harness's own test requires to be empty.
public final class TraceRandomTransformer implements ClassFileTransformer {
    private static final ClassDesc TRACE = ClassDesc.of(TraceRandom.class.getName());
    private static final ClassDesc THREAD_LOCAL_RANDOM = ClassDesc.of("java.util.concurrent.ThreadLocalRandom");
    private static final ClassDesc SECURE_RANDOM = ClassDesc.of("java.security.SecureRandom");
    private static final ClassDesc SPLITTABLE_RANDOM = ClassDesc.of("java.util.SplittableRandom");
    private static final ClassDesc RANDOM_GENERATOR = ClassDesc.of("java.util.random.RandomGenerator");
    private static final ClassDesc STRING = ClassDesc.of("java.lang.String");
    private static final ClassDesc UUID = ClassDesc.of("java.util.UUID");

    /// The instance methods of `ThreadLocalRandom` that [java.util.random.RandomGenerator] declares with the same
    /// descriptor, which an interface call reaches.
    private static final Set<String> GENERATOR_METHODS = Set.of("nextInt", "nextLong", "nextDouble", "nextFloat",
            "nextBoolean", "nextBytes", "nextGaussian", "nextExponential", "ints", "longs", "doubles");

    private final String location;
    private final List<String> rewritten = new CopyOnWriteArrayList<>();
    private final List<String> unrewritten = new CopyOnWriteArrayList<>();
    private final List<String> failures = new CopyOnWriteArrayList<>();
    private final List<String> stale = new CopyOnWriteArrayList<>();

    /// Creates a transformer of the classes whose code source location is `location`.
    ///
    /// @param location the code source location of Parley's main classes
    TraceRandomTransformer(String location) {
        this.location = location;
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer) {
        if (protectionDomain == null || protectionDomain.getCodeSource() == null
                || protectionDomain.getCodeSource().getLocation() == null
                || !location.equals(protectionDomain.getCodeSource().getLocation().toString())) {
            return null;
        }
        try {
            var result = instrument(classfileBuffer, loader, rewritten, unrewritten);
            if (result != null && classBeingRedefined != null && initializerSites(classfileBuffer)) {
                // its static initializer already ran, so the generators it created are the JDK's own
                stale.add(className.replace('/', '.'));
            }
            return result;
        } catch (Throwable throwable) {
            failures.add(className + ": " + throwable);
            return null;
        }
    }

    /// {@return the sites rewritten so far, by name}
    List<String> rewritten() {
        return List.copyOf(rewritten);
    }

    /// {@return the random constructions left as they are, by name}
    List<String> unrewritten() {
        return List.copyOf(unrewritten);
    }

    /// {@return the classes the rewrite failed on, with the reason}
    List<String> failures() {
        return List.copyOf(failures);
    }

    /// {@return the classes rewritten after their static initializer created a generator, which stays unseeded}
    List<String> stale() {
        return List.copyOf(stale);
    }

    /// {@return whether a class's static initializer holds a random call site}
    static boolean initializerSites(byte[] bytes) {
        var model = ClassFile.of().parse(bytes);
        var name = model.thisClass().asInternalName().replace('/', '.') + ".<clinit>#";
        return sites(bytes).stream().anyMatch(site -> site.startsWith(name));
    }

    /// {@return the random call sites of a class file, by name, as the rewrite names them: what it must rewrite}
    ///
    /// @param bytes the class file
    public static List<String> sites(byte[] bytes) {
        var model = ClassFile.of().parse(bytes);
        var sites = new ArrayList<String>();
        for (var method : model.methods()) {
            var code = method.code();
            if (code.isEmpty()) {
                continue;
            }
            var ordinal = 0;
            for (var element : code.get().elementList()) {
                if (isCurrent(element) || isSecureFactory(element) || isRandomUuid(element)
                        || element instanceof NewObjectInstruction created
                        && (created.className().asSymbol().equals(SECURE_RANDOM)
                        || created.className().asSymbol().equals(SPLITTABLE_RANDOM))) {
                    sites.add(name(model, method, ordinal++));
                }
            }
        }
        return sites;
    }

    /// {@return `bytes` rewritten, or `null` when the class has no random call site}
    static byte[] instrument(byte[] bytes, ClassLoader loader, List<String> rewritten, List<String> unrewritten) {
        var model = ClassFile.of().parse(bytes);
        if (sites(bytes).isEmpty() && model.methods().stream().noneMatch(TraceRandomTransformer::callsGenerator)) {
            return null;
        }
        var resolver = ClassHierarchyResolver.ofResourceParsing(loader == null ? ClassLoader.getSystemClassLoader()
                : loader).orElse(ClassHierarchyResolver.defaultResolver()).cached();
        var writer = ClassFile.of(ClassFile.ClassHierarchyResolverOption.of(resolver));
        return writer.transformClass(model, (builder, element) -> {
            if (element instanceof MethodModel method && method.code().isPresent()) {
                builder.transformMethod(method, MethodTransform.transformingCode(new Sites(model, method, rewritten,
                        unrewritten)));
            } else {
                builder.with(element);
            }
        });
    }

    private static boolean callsGenerator(MethodModel method) {
        return method.code().stream().flatMap(code -> code.elementList().stream())
                .anyMatch(element -> element instanceof InvokeInstruction invoke
                        && invoke.owner().asSymbol().equals(THREAD_LOCAL_RANDOM));
    }

    /// {@return whether an element calls a static factory of `SecureRandom` (`getInstance`, `getInstanceStrong`)}
    private static boolean isSecureFactory(CodeElement element) {
        return element instanceof InvokeInstruction invoke && invoke.opcode() == Opcode.INVOKESTATIC
                && invoke.owner().asSymbol().equals(SECURE_RANDOM) && invoke.name().stringValue().startsWith("getInstance")
                && invoke.typeSymbol().returnType().equals(SECURE_RANDOM);
    }

    /// {@return whether an element calls `UUID.randomUUID()`}
    private static boolean isRandomUuid(CodeElement element) {
        return element instanceof InvokeInstruction invoke && invoke.opcode() == Opcode.INVOKESTATIC
                && invoke.owner().asSymbol().equals(UUID) && invoke.name().equalsString("randomUUID");
    }

    private static boolean isCurrent(CodeElement element) {
        return element instanceof InvokeInstruction invoke && invoke.opcode() == Opcode.INVOKESTATIC
                && invoke.owner().asSymbol().equals(THREAD_LOCAL_RANDOM) && invoke.name().equalsString("current");
    }

    private static String name(ClassModel model, MethodModel method, int ordinal) {
        return model.thisClass().asInternalName().replace('/', '.') + "." + method.methodName().stringValue() + "#"
                + ordinal;
    }

    /// The rewrite of one method: a construction is held back while it matches `new`, `dup`, `<init>()V`.
    private static final class Sites implements CodeTransform {
        private final ClassModel model;
        private final MethodModel method;
        private final List<String> rewritten;
        private final List<String> unrewritten;
        private final List<CodeElement> held = new ArrayList<>();
        private ClassDesc constructed;
        private int ordinal;

        Sites(ClassModel model, MethodModel method, List<String> rewritten, List<String> unrewritten) {
            this.model = model;
            this.method = method;
            this.rewritten = rewritten;
            this.unrewritten = unrewritten;
        }

        @Override
        public void accept(CodeBuilder builder, CodeElement element) {
            if (constructed != null) {
                if (held.size() == 1 && element instanceof StackInstruction stack && stack.opcode() == Opcode.DUP) {
                    held.add(element);
                    return;
                }
                if (held.size() == 2 && element instanceof InvokeInstruction invoke
                        && invoke.opcode() == Opcode.INVOKESPECIAL && invoke.owner().asSymbol().equals(constructed)
                        && invoke.name().equalsString("<init>") && invoke.typeSymbol().parameterCount() == 0) {
                    var site = name(model, method, ordinal++);
                    builder.ldc(site);
                    if (constructed.equals(SECURE_RANDOM)) {
                        builder.invokestatic(TRACE, "secure", MethodTypeDesc.of(SECURE_RANDOM, STRING));
                    } else {
                        builder.invokestatic(TRACE, "splittable", MethodTypeDesc.of(SPLITTABLE_RANDOM, STRING));
                    }
                    rewritten.add(site);
                    held.clear();
                    constructed = null;
                    return;
                }
                flush(builder);
            }
            if (element instanceof NewObjectInstruction created
                    && (created.className().asSymbol().equals(SECURE_RANDOM)
                    || created.className().asSymbol().equals(SPLITTABLE_RANDOM))) {
                constructed = created.className().asSymbol();
                held.add(element);
                return;
            }
            if (isSecureFactory(element)) {
                var site = name(model, method, ordinal++);
                builder.with(element);
                builder.ldc(site);
                builder.invokestatic(TRACE, "wrap", MethodTypeDesc.of(SECURE_RANDOM, SECURE_RANDOM, STRING));
                rewritten.add(site);
                return;
            }
            if (isRandomUuid(element)) {
                var site = name(model, method, ordinal++);
                builder.ldc(site);
                builder.invokestatic(TRACE, "uuid", MethodTypeDesc.of(UUID, STRING));
                rewritten.add(site);
                return;
            }
            if (isCurrent(element)) {
                var site = name(model, method, ordinal++);
                builder.ldc(site);
                builder.invokestatic(TRACE, "current", MethodTypeDesc.of(RANDOM_GENERATOR, STRING));
                rewritten.add(site);
                return;
            }
            if (element instanceof InvokeInstruction invoke && invoke.owner().asSymbol().equals(THREAD_LOCAL_RANDOM)
                    && invoke.opcode() == Opcode.INVOKEVIRTUAL) {
                if (!GENERATOR_METHODS.contains(invoke.name().stringValue())) {
                    throw new IllegalStateException("ThreadLocalRandom." + invoke.name().stringValue()
                            + " has no RandomGenerator counterpart");
                }
                builder.invokeinterface(RANDOM_GENERATOR, invoke.name().stringValue(), invoke.typeSymbol());
                return;
            }
            builder.with(element);
        }

        @Override
        public void atEnd(CodeBuilder builder) {
            if (constructed != null) {
                flush(builder);
            }
        }

        /// Writes a held construction as it was and lists it as left unrewritten.
        private void flush(CodeBuilder builder) {
            unrewritten.add(name(model, method, ordinal++) + " (" + constructed.displayName() + ")");
            held.forEach(builder::with);
            held.clear();
            constructed = null;
        }
    }
}
