package com.github.auties00.parley.harness.watchdog.lock;

import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassHierarchyResolver;
import java.lang.classfile.ClassModel;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.Label;
import java.lang.classfile.MethodModel;
import java.lang.classfile.MethodTransform;
import java.lang.classfile.Opcode;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.LineNumber;
import java.lang.classfile.instruction.MonitorInstruction;
import java.lang.classfile.instruction.ReturnInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.reflect.AccessFlag;
import java.security.ProtectionDomain;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/// Rewrites the classes loaded from one code source, Parley's main classes, so that each lock acquisition and
/// release calls [LockOrder].
///
/// - `monitorenter` becomes `LockOrder.beforeMonitor`, `monitorenter`, `LockOrder.afterMonitor`;
/// - `monitorexit` becomes `LockOrder.releaseMonitor`, `monitorexit`;
/// - a `synchronized` method calls `LockOrder.enterSynchronized` first and `LockOrder.releaseMonitor` before each
///   return and, through a handler of its own covering the whole body, before an exception leaves it;
/// - a virtual or interface call of `lock`, `lockInterruptibly`, `tryLock` or `unlock` whose owner is assignable to
///   `java.util.concurrent.locks.Lock` (the interface itself, `ReentrantLock`, the read and write locks of a
///   `ReentrantReadWriteLock`, a subclass of any of them, Parley's own included) becomes the `LockOrder` method of the
///   same name, which makes the call. The owner's hierarchy is read from the class files the defining loader finds, so
///   no class is loaded to answer it; a `super.lock()` call (`invokespecial`) is left as it is.
///
/// Each call carries the site, as a stack frame prints it, so a report names the line. Methods that take no lock are
/// left as they are.
final class LockOrderTransformer implements ClassFileTransformer {
    private static final ClassDesc LOCK_ORDER = ClassDesc.of(LockOrder.class.getName());
    private static final ClassDesc LOCK = ClassDesc.of("java.util.concurrent.locks.Lock");
    private static final ClassDesc TIME_UNIT = ClassDesc.of("java.util.concurrent.TimeUnit");
    private static final String LOCK_NAME = "java/util/concurrent/locks/Lock";
    private static final MethodTypeDesc LOCK_SITE = MethodTypeDesc.of(ConstantDescs.CD_void, LOCK,
            ConstantDescs.CD_String);
    private static final MethodTypeDesc TRY_LOCK_SITE = MethodTypeDesc.of(ConstantDescs.CD_boolean, LOCK,
            ConstantDescs.CD_String);
    private static final MethodTypeDesc TIMED_TRY_LOCK_SITE = MethodTypeDesc.of(ConstantDescs.CD_boolean, LOCK,
            ConstantDescs.CD_long, TIME_UNIT, ConstantDescs.CD_String);
    private static final MethodTypeDesc UNLOCK = MethodTypeDesc.of(ConstantDescs.CD_void, LOCK);
    private static final MethodTypeDesc MONITOR_SITE = MethodTypeDesc.of(ConstantDescs.CD_void,
            ConstantDescs.CD_Object, ConstantDescs.CD_String);
    private static final MethodTypeDesc MONITOR = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_Object);

    private final String location;
    private final AtomicInteger classes = new AtomicInteger();
    private final AtomicInteger sites = new AtomicInteger();
    private final List<String> failures = new CopyOnWriteArrayList<>();
    /// Whether a class, by loader and internal name, is assignable to `Lock`.
    private final Map<ClassLoader, Map<String, Boolean>> lockTypes = new ConcurrentHashMap<>();

    /// Creates a transformer of the classes whose code source location is `location`.
    LockOrderTransformer(String location) {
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
            var result = instrument(classfileBuffer, loader);
            if (result != null) {
                classes.incrementAndGet();
            }
            return result;
        } catch (Throwable throwable) {
            failures.add(className + ": " + throwable);
            return null;
        }
    }

    /// {@return the classes rewritten so far}
    int classes() {
        return classes.get();
    }

    /// {@return the acquisitions and releases rewritten so far}
    int sites() {
        return sites.get();
    }

    /// {@return the classes that could not be rewritten, with the reason}
    List<String> failures() {
        return List.copyOf(failures);
    }

    /// {@return `bytes` rewritten, or `null` when no method of the class takes a lock}
    byte[] instrument(byte[] bytes, ClassLoader loader) {
        var parser = ClassFile.of();
        var model = parser.parse(bytes);
        var definingLoader = loader == null ? ClassLoader.getSystemClassLoader() : loader;
        if (model.methods().stream().noneMatch(method -> takesLocks(method, definingLoader))) {
            return null;
        }
        var source = model.findAttribute(Attributes.sourceFile()).map(file -> file.sourceFile().stringValue())
                .orElse("Unknown Source");
        var resolver = ClassHierarchyResolver.ofResourceParsing(loader == null ? ClassLoader.getSystemClassLoader()
                : loader).orElse(ClassHierarchyResolver.defaultResolver()).cached();
        var writer = ClassFile.of(ClassFile.ClassHierarchyResolverOption.of(resolver));
        return writer.transformClass(model, (builder, element) -> {
            if (element instanceof MethodModel method && takesLocks(method, definingLoader)) {
                builder.transformMethod(method, MethodTransform.transformingCode(new Sites(model, method, source,
                        definingLoader)));
            } else {
                builder.with(element);
            }
        });
    }

    private boolean takesLocks(MethodModel method, ClassLoader loader) {
        if (method.flags().has(AccessFlag.SYNCHRONIZED)) {
            return true;
        }
        var code = method.code();
        if (code.isEmpty()) {
            return false;
        }
        for (var element : code.get()) {
            if (element instanceof MonitorInstruction
                    || element instanceof InvokeInstruction invoke && isLockCall(invoke, loader)) {
                return true;
            }
        }
        return false;
    }

    private boolean isLockCall(InvokeInstruction invoke, ClassLoader loader) {
        if (invoke.opcode() != Opcode.INVOKEVIRTUAL && invoke.opcode() != Opcode.INVOKEINTERFACE) {
            return false;
        }
        var name = invoke.name().stringValue();
        var type = invoke.type().stringValue();
        var shape = switch (name) {
            case "lock", "lockInterruptibly", "unlock" -> type.equals("()V");
            case "tryLock" -> type.equals("()Z") || type.equals("(JLjava/util/concurrent/TimeUnit;)Z");
            default -> false;
        };
        return shape && isLockType(invoke.owner().asInternalName(), loader);
    }

    /// {@return whether the class `internalName`, as `loader` finds it, is `Lock` or implements it}
    boolean isLockType(String internalName, ClassLoader loader) {
        if (internalName.equals(LOCK_NAME)) {
            return true;
        }
        if (internalName.startsWith("[")) {
            return false;
        }
        var known = lockTypes.computeIfAbsent(loader, _ -> new ConcurrentHashMap<>());
        var cached = known.get(internalName);
        if (cached != null) {
            return cached;
        }
        var answer = false;
        var parsed = readClass(internalName, loader);
        if (parsed.isPresent()) {
            var model = parsed.get();
            var parents = new java.util.ArrayList<String>();
            model.superclass().ifPresent(entry -> parents.add(entry.asInternalName()));
            model.interfaces().forEach(entry -> parents.add(entry.asInternalName()));
            for (var parent : parents) {
                if (isLockType(parent, loader)) {
                    answer = true;
                    break;
                }
            }
        }
        known.put(internalName, answer);
        return answer;
    }

    private static Optional<ClassModel> readClass(String internalName, ClassLoader loader) {
        var resource = internalName + ".class";
        try (InputStream input = loader.getResourceAsStream(resource)) {
            if (input != null) {
                return Optional.of(ClassFile.of().parse(input.readAllBytes()));
            }
        } catch (IOException | IllegalArgumentException _) {
            return Optional.empty();
        }
        try (InputStream input = ClassLoader.getSystemResourceAsStream(resource)) {
            return input == null ? Optional.empty() : Optional.of(ClassFile.of().parse(input.readAllBytes()));
        } catch (IOException | IllegalArgumentException _) {
            return Optional.empty();
        }
    }

    /// The rewriting of one method's code.
    private final class Sites implements CodeTransform {
        private final ClassDesc owner;
        private final String prefix;
        private final boolean synchronizedMethod;
        private final boolean staticMethod;
        private final ClassLoader loader;
        private int line;
        private Label start;

        Sites(ClassModel model, MethodModel method, String source, ClassLoader loader) {
            this.loader = loader;
            this.owner = model.thisClass().asSymbol();
            this.prefix = model.thisClass().asInternalName().replace('/', '.') + "." + method.methodName().stringValue()
                    + "(" + source + ":";
            this.synchronizedMethod = method.flags().has(AccessFlag.SYNCHRONIZED);
            this.staticMethod = method.flags().has(AccessFlag.STATIC);
            this.line = method.code().flatMap(code -> code.elementList().stream()
                    .filter(element -> element instanceof LineNumber).map(element -> ((LineNumber) element).line())
                    .findFirst()).orElse(0);
        }

        private String site() {
            return prefix + line + ")";
        }

        private void loadMonitor(CodeBuilder builder) {
            if (staticMethod) {
                builder.ldc(owner);
            } else {
                builder.aload(0);
            }
        }

        @Override
        public void atStart(CodeBuilder builder) {
            if (synchronizedMethod) {
                loadMonitor(builder);
                builder.ldc(site());
                builder.invokestatic(LOCK_ORDER, "enterSynchronized", MONITOR_SITE);
                start = builder.newBoundLabel();
                sites.incrementAndGet();
            }
        }

        @Override
        public void accept(CodeBuilder builder, CodeElement element) {
            switch (element) {
                case LineNumber number -> {
                    line = number.line();
                    builder.with(element);
                }
                case MonitorInstruction monitor when monitor.opcode() == Opcode.MONITORENTER -> {
                    builder.dup();
                    builder.ldc(site());
                    builder.invokestatic(LOCK_ORDER, "beforeMonitor", MONITOR_SITE);
                    builder.dup();
                    builder.with(element);
                    builder.ldc(site());
                    builder.invokestatic(LOCK_ORDER, "afterMonitor", MONITOR_SITE);
                    sites.incrementAndGet();
                }
                case MonitorInstruction _ -> {
                    builder.dup();
                    builder.invokestatic(LOCK_ORDER, "releaseMonitor", MONITOR);
                    builder.with(element);
                }
                case InvokeInstruction invoke when isLockCall(invoke, loader) -> {
                    var name = invoke.name().stringValue();
                    switch (name) {
                        case "unlock" -> builder.invokestatic(LOCK_ORDER, "unlock", UNLOCK);
                        case "tryLock" -> {
                            builder.ldc(site());
                            var timed = invoke.type().stringValue().startsWith("(J");
                            builder.invokestatic(LOCK_ORDER, "tryLock", timed ? TIMED_TRY_LOCK_SITE : TRY_LOCK_SITE);
                        }
                        default -> {
                            builder.ldc(site());
                            builder.invokestatic(LOCK_ORDER, name, LOCK_SITE);
                        }
                    }
                    sites.incrementAndGet();
                }
                case ReturnInstruction _ when synchronizedMethod -> {
                    loadMonitor(builder);
                    builder.invokestatic(LOCK_ORDER, "releaseMonitor", MONITOR);
                    builder.with(element);
                }
                default -> builder.with(element);
            }
        }

        @Override
        public void atEnd(CodeBuilder builder) {
            if (synchronizedMethod) {
                var end = builder.newBoundLabel();
                var handler = builder.newLabel();
                builder.exceptionCatchAll(start, end, handler);
                builder.labelBinding(handler);
                loadMonitor(builder);
                builder.invokestatic(LOCK_ORDER, "releaseMonitor", MONITOR);
                builder.athrow();
            }
        }
    }
}
