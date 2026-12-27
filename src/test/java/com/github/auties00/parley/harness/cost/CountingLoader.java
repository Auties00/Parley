package com.github.auties00.parley.harness.cost;

import java.io.IOException;
import java.io.UncheckedIOException;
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
import java.lang.classfile.instruction.BranchInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.LabelTarget;
import java.lang.classfile.instruction.LookupSwitchInstruction;
import java.lang.classfile.instruction.SwitchCase;
import java.lang.classfile.instruction.TableSwitchInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/// A class loader that loads Parley's classes, and the harness's own test subjects, child first from the class path,
/// with a call to [WorkCounter#tick(int)] at the entry of every method and before every backward branch, and each call
/// of a JDK method whose cost grows with its input replaced by the counted call of [JdkWork]; every other
/// class of the `com.github.auties00.parley` packages (test helpers, workloads, the counter) is loaded child first as
/// it is, so it links against the instrumented classes, and the rest comes from the parent.
///
/// The library's classes are told apart from the test classes by the class path entry they come from: the one that
/// holds `PeerConnection`. Nothing is instrumented from a list of names, so a class added to the library is counted
/// without a change here.
final class CountingLoader extends ClassLoader {
    /// The package prefix of every class this loader defines itself.
    private static final String PARLEY = "com.github.auties00.parley.";
    /// The package of the harness's own subjects, instrumented like the library so the counter can be tested.
    static final String SUBJECTS = PARLEY + "harness.cost.subject.";
    /// A class of the library, whose class path entry is the library's.
    private static final String ANCHOR = "com/github/auties00/parley/peer/PeerConnection.class";
    private static final ClassDesc COUNTER = ClassDesc.of(WorkCounter.class.getName());
    private static final MethodTypeDesc TICK = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_int);
    private static final ClassDesc JDK_WORK = ClassDesc.of(JdkWork.class.getName());

    /// The counted call of [JdkWork] that replaces each JDK call, by the call's kind, name and descriptor: `list` a
    /// virtual or interface call on a type of `java.util`, `string` and `builder` on `String` and `StringBuilder`,
    /// `system` the static `System.arraycopy`.
    private static final Map<String, String> JDK_CALLS = Map.ofEntries(
            Map.entry("list add (ILjava/lang/Object;)V", "listAddAt"),
            Map.entry("list remove (I)Ljava/lang/Object;", "listRemoveAt"),
            Map.entry("list addAll (ILjava/util/Collection;)Z", "listAddAllAt"),
            Map.entry("list get (I)Ljava/lang/Object;", "listGet"),
            Map.entry("list indexOf (Ljava/lang/Object;)I", "indexOf"),
            Map.entry("list lastIndexOf (Ljava/lang/Object;)I", "lastIndexOf"),
            Map.entry("list contains (Ljava/lang/Object;)Z", "contains"),
            Map.entry("list remove (Ljava/lang/Object;)Z", "removeElement"),
            Map.entry("list containsAll (Ljava/util/Collection;)Z", "containsAll"),
            Map.entry("list removeAll (Ljava/util/Collection;)Z", "removeAll"),
            Map.entry("list retainAll (Ljava/util/Collection;)Z", "retainAll"),
            Map.entry("list removeIf (Ljava/util/function/Predicate;)Z", "removeIf"),
            Map.entry("list containsValue (Ljava/lang/Object;)Z", "containsValue"),
            Map.entry("string indexOf (Ljava/lang/String;)I", "stringIndexOf"),
            Map.entry("string indexOf (Ljava/lang/String;I)I", "stringIndexOfFrom"),
            Map.entry("string indexOf (I)I", "stringIndexOfChar"),
            Map.entry("string indexOf (II)I", "stringIndexOfCharFrom"),
            Map.entry("string lastIndexOf (Ljava/lang/String;)I", "stringLastIndexOf"),
            Map.entry("string lastIndexOf (I)I", "stringLastIndexOfChar"),
            Map.entry("string contains (Ljava/lang/CharSequence;)Z", "stringContains"),
            Map.entry("string split (Ljava/lang/String;)[Ljava/lang/String;", "stringSplit"),
            Map.entry("string split (Ljava/lang/String;I)[Ljava/lang/String;", "stringSplitLimit"),
            Map.entry("string replace (Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;",
                    "stringReplace"),
            Map.entry("string replace (CC)Ljava/lang/String;", "stringReplaceChar"),
            Map.entry("string replaceAll (Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", "stringReplaceAll"),
            Map.entry("string replaceFirst (Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                    "stringReplaceFirst"),
            Map.entry("string matches (Ljava/lang/String;)Z", "stringMatches"),
            Map.entry("builder insert (ILjava/lang/String;)Ljava/lang/StringBuilder;", "builderInsertString"),
            Map.entry("builder insert (IC)Ljava/lang/StringBuilder;", "builderInsertChar"),
            Map.entry("builder deleteCharAt (I)Ljava/lang/StringBuilder;", "builderDeleteCharAt"),
            Map.entry("builder delete (II)Ljava/lang/StringBuilder;", "builderDelete"),
            Map.entry("builder indexOf (Ljava/lang/String;)I", "builderIndexOf"),
            Map.entry("system arraycopy (Ljava/lang/Object;ILjava/lang/Object;II)V", "arraycopy"));

    /// Whether a JDK type, by internal name, is a `java.util.Collection` or a `java.util.Map`.
    private static final Map<String, String> JDK_KINDS = new ConcurrentHashMap<>();

    /// The classes the probe defines in the class path loader, which stay there.
    private static final Set<String> OWN = Set.of(CostProbe.class.getName(), CountingLoader.class.getName(),
            CountingLoader.class.getName() + "$Counting");

    /// The URL prefix of the library's class path entry.
    private final String libraryRoot;
    /// The class file reader and writer, resolving the class hierarchy from the class path for the stack maps.
    private final ClassFile classFile;
    /// The name of each instrumented method, by id.
    private final List<String> methods = Collections.synchronizedList(new ArrayList<>());
    /// The classes that could not be instrumented, with the reason; a run with any of them is rejected.
    private final List<String> failures = Collections.synchronizedList(new ArrayList<>());
    /// How many classes were instrumented.
    private int instrumented;

    CountingLoader(ClassLoader parent) {
        super("parley-cost", parent);
        var anchor = parent.getResource(ANCHOR);
        if (anchor == null) {
            throw new IllegalStateException("the library is not on the class path: " + ANCHOR);
        }
        var url = anchor.toString();
        this.libraryRoot = url.substring(0, url.length() - ANCHOR.length());
        this.classFile = ClassFile.of(ClassFile.ClassHierarchyResolverOption.of(
                ClassHierarchyResolver.ofResourceParsing(parent).orElse(ClassHierarchyResolver.defaultResolver())
                        .cached()));
    }

    /// {@return the names of the instrumented methods, by id}
    List<String> methods() {
        return List.copyOf(methods);
    }

    /// {@return the classes that could not be instrumented, with the reason}
    List<String> failures() {
        return List.copyOf(failures);
    }

    /// {@return how many classes were instrumented}
    synchronized int instrumented() {
        return instrumented;
    }

    /// Loads, without initializing them, every class of the library and every harness subject, so every method has its
    /// id before anything is measured and no class is transformed on a measured thread.
    void preload() throws IOException, URISyntaxException, ClassNotFoundException {
        var names = new ArrayList<String>(classesUnder(libraryRoot, ""));
        var probe = CostProbe.class.getName().replace('.', '/') + ".class";
        var probeUrl = getParent().getResource(probe).toString();
        names.addAll(classesUnder(probeUrl.substring(0, probeUrl.length() - probe.length()),
                SUBJECTS.replace('.', '/')));
        for (var name : names) {
            Class.forName(name, false, this);
        }
    }

    /// {@return the binary names of the class files under `prefix` of the class path entry `root`}
    private static List<String> classesUnder(String root, String prefix) throws IOException, URISyntaxException {
        var base = Path.of(new java.net.URI(root));
        var start = base.resolve(prefix);
        if (!Files.isDirectory(start)) {
            throw new IllegalStateException("not a class directory: " + start);
        }
        try (Stream<Path> files = Files.walk(start)) {
            return files.filter(file -> file.toString().endsWith(".class"))
                    .map(file -> base.relativize(file).toString().replace('\\', '/'))
                    .filter(name -> !name.equals("module-info.class") && !name.endsWith("/package-info.class"))
                    .map(name -> name.substring(0, name.length() - ".class".length()).replace('/', '.'))
                    .sorted()
                    .toList();
        }
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        if (!name.startsWith(PARLEY) || OWN.contains(name)) {
            return super.loadClass(name, resolve);
        }
        synchronized (getClassLoadingLock(name)) {
            var loaded = findLoadedClass(name);
            if (loaded == null) {
                var resource = name.replace('.', '/') + ".class";
                var url = getParent().getResource(resource);
                if (url == null) {
                    throw new ClassNotFoundException(name);
                }
                byte[] bytes;
                try (var in = url.openStream()) {
                    bytes = in.readAllBytes();
                } catch (IOException exception) {
                    throw new UncheckedIOException(exception);
                }
                if (url.toString().startsWith(libraryRoot) || name.startsWith(SUBJECTS)) {
                    bytes = instrument(name, bytes);
                }
                loaded = defineClass(name, bytes, 0, bytes.length);
            }
            if (resolve) {
                resolveClass(loaded);
            }
            return loaded;
        }
    }

    /// {@return the class file with its methods counting, or the original one when it cannot be instrumented}
    private byte[] instrument(String name, byte[] bytes) {
        try {
            ClassModel model = classFile.parse(bytes);
            var result = classFile.transformClass(model, (builder, element) -> {
                if (element instanceof MethodModel method && method.code().isPresent()) {
                    var id = register(name + "." + method.methodName().stringValue()
                            + method.methodType().stringValue());
                    builder.transformMethod(method, MethodTransform.transformingCode(new Counting(id)));
                } else {
                    builder.with(element);
                }
            });
            synchronized (this) {
                instrumented++;
            }
            return result;
        } catch (RuntimeException | LinkageError exception) {
            failures.add(name + ": " + exception);
            return bytes;
        }
    }

    private int register(String method) {
        synchronized (methods) {
            methods.add(method);
            return methods.size() - 1;
        }
    }

    /// The transform of one method's code: a tick at the start, and one before each branch to a label already
    /// passed, which in a class file's order is a backward branch.
    private static final class Counting implements CodeTransform {
        private final int id;
        private final Set<Label> passed = new HashSet<>();

        Counting(int id) {
            this.id = id;
        }

        @Override
        public void atStart(CodeBuilder builder) {
            tick(builder);
        }

        @Override
        public void accept(CodeBuilder builder, CodeElement element) {
            switch (element) {
                case LabelTarget target -> passed.add(target.label());
                case BranchInstruction branch when passed.contains(branch.target()) -> tick(builder);
                case TableSwitchInstruction table when backward(table.defaultTarget(), table.cases()) -> tick(builder);
                case LookupSwitchInstruction lookup when backward(lookup.defaultTarget(), lookup.cases()) ->
                        tick(builder);
                case InvokeInstruction invoke when jdkCall(invoke) != null -> {
                    var helper = jdkCall(invoke);
                    var original = invoke.typeSymbol();
                    var parameters = new ArrayList<ClassDesc>();
                    if (invoke.opcode() != Opcode.INVOKESTATIC) {
                        var owner = invoke.owner().asInternalName();
                        parameters.add(owner.startsWith("java/util/") ? ConstantDescs.CD_Object
                                : invoke.owner().asSymbol());
                    }
                    parameters.addAll(original.parameterList());
                    parameters.add(ConstantDescs.CD_int);
                    builder.loadConstant(id).invokestatic(JDK_WORK, helper,
                            MethodTypeDesc.of(original.returnType(), parameters));
                    return;
                }
                default -> {
                }
            }
            builder.with(element);
        }

        /// {@return the [JdkWork] method that replaces `invoke`, or `null` when it is no JDK call whose cost grows}
        private static String jdkCall(InvokeInstruction invoke) {
            var owner = invoke.owner().asInternalName();
            var kind = switch (invoke.opcode()) {
                case INVOKEVIRTUAL, INVOKEINTERFACE -> owner.startsWith("java/util/") ? collectionKind(owner)
                        : owner.equals("java/lang/String") ? "string"
                        : owner.equals("java/lang/StringBuilder") ? "builder" : null;
                case INVOKESTATIC -> owner.equals("java/lang/System") ? "system" : null;
                default -> null;
            };
            if (kind == null) {
                return null;
            }
            var name = invoke.name().stringValue();
            if (kind.equals("map")) {
                return name.equals("containsValue") ? JDK_CALLS.get("list containsValue " + invoke.type().stringValue())
                        : null;
            }
            if (kind.equals("list") && name.equals("containsValue")) {
                return null;
            }
            return JDK_CALLS.get(kind + " " + name + " " + invoke.type().stringValue());
        }

        /// {@return `list` when the JDK type `owner` is a `Collection`, `map` when it is a `Map`, else `null`}
        private static String collectionKind(String owner) {
            var kind = JDK_KINDS.computeIfAbsent(owner, name -> assignable(name, "java/util/Collection") ? "list"
                    : assignable(name, "java/util/Map") ? "map" : "");
            return kind.isEmpty() ? null : kind;
        }

        /// {@return whether the JDK type `name` is `target` or extends or implements it, read from its class file}
        private static boolean assignable(String name, String target) {
            if (name.equals(target)) {
                return true;
            }
            try (var input = ClassLoader.getSystemResourceAsStream(name + ".class")) {
                if (input == null) {
                    return false;
                }
                var model = ClassFile.of().parse(input.readAllBytes());
                if (model.superclass().isPresent() && assignable(model.superclass().get().asInternalName(), target)) {
                    return true;
                }
                for (var parent : model.interfaces()) {
                    if (assignable(parent.asInternalName(), target)) {
                        return true;
                    }
                }
                return false;
            } catch (IOException | IllegalArgumentException exception) {
                return false;
            }
        }

        private boolean backward(Label fallback, List<SwitchCase> cases) {
            if (passed.contains(fallback)) {
                return true;
            }
            for (var item : cases) {
                if (passed.contains(item.target())) {
                    return true;
                }
            }
            return false;
        }

        private void tick(CodeBuilder builder) {
            builder.loadConstant(id).invokestatic(COUNTER, "tick", TICK);
        }
    }
}
