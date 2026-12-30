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
/// of a JDK method whose cost grows with its input (the positional list edits and searches, the string searches, the
/// bulk array, buffer, string, digest, MAC, cipher and regular expression methods) replaced by the counted call of
/// [JdkWork]; every other
/// class of the `com.github.auties00.parley` packages (test helpers, workloads, the counter) is loaded child first as
/// it is, so it links against the instrumented classes, and the rest comes from the parent.
///
/// Each library call of `ThreadLocalRandom.current()` is replaced by [FixedRandom#current()], and the draws on it are
/// made on that `java.util.Random`, so the library's random values are the same in every run.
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
    /// The fixed random source that replaces `ThreadLocalRandom` in the library ([FixedRandom]).
    private static final ClassDesc FIXED_RANDOM = ClassDesc.of(FixedRandom.class.getName());
    private static final ClassDesc RANDOM = ClassDesc.of("java.util.Random");
    private static final String THREAD_LOCAL_RANDOM = "java/util/concurrent/ThreadLocalRandom";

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

    // exact-owner calls: generated by tools/cost/gen_jdkwork.py (begin)
    /// The counted call of [JdkWork] that replaces each call of a JDK bulk method, by owner, name and descriptor.
    private static final Map<String, String> JDK_EXACT = Map.ofEntries(
            Map.entry("java/util/Arrays fill ([BB)V", "bulk0_fill"),
            Map.entry("java/util/Arrays fill ([BIIB)V", "bulk1_fill"),
            Map.entry("java/util/Arrays equals ([B[B)Z", "bulk2_equals"),
            Map.entry("java/util/Arrays equals ([BII[BII)Z", "bulk3_equals"),
            Map.entry("java/util/Arrays hashCode ([B)I", "bulk4_hashCode"),
            Map.entry("java/util/Arrays mismatch ([B[B)I", "bulk5_mismatch"),
            Map.entry("java/util/Arrays mismatch ([BII[BII)I", "bulk6_mismatch"),
            Map.entry("java/util/Arrays sort ([B)V", "bulk7_sort"),
            Map.entry("java/util/Arrays sort ([BII)V", "bulk8_sort"),
            Map.entry("java/util/Arrays copyOf ([BI)[B", "bulk9_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([BII)[B", "bulk10_copyOfRange"),
            Map.entry("java/util/Arrays fill ([CC)V", "bulk11_fill"),
            Map.entry("java/util/Arrays fill ([CIIC)V", "bulk12_fill"),
            Map.entry("java/util/Arrays equals ([C[C)Z", "bulk13_equals"),
            Map.entry("java/util/Arrays equals ([CII[CII)Z", "bulk14_equals"),
            Map.entry("java/util/Arrays hashCode ([C)I", "bulk15_hashCode"),
            Map.entry("java/util/Arrays mismatch ([C[C)I", "bulk16_mismatch"),
            Map.entry("java/util/Arrays mismatch ([CII[CII)I", "bulk17_mismatch"),
            Map.entry("java/util/Arrays sort ([C)V", "bulk18_sort"),
            Map.entry("java/util/Arrays sort ([CII)V", "bulk19_sort"),
            Map.entry("java/util/Arrays copyOf ([CI)[C", "bulk20_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([CII)[C", "bulk21_copyOfRange"),
            Map.entry("java/util/Arrays fill ([SS)V", "bulk22_fill"),
            Map.entry("java/util/Arrays fill ([SIIS)V", "bulk23_fill"),
            Map.entry("java/util/Arrays equals ([S[S)Z", "bulk24_equals"),
            Map.entry("java/util/Arrays equals ([SII[SII)Z", "bulk25_equals"),
            Map.entry("java/util/Arrays hashCode ([S)I", "bulk26_hashCode"),
            Map.entry("java/util/Arrays mismatch ([S[S)I", "bulk27_mismatch"),
            Map.entry("java/util/Arrays mismatch ([SII[SII)I", "bulk28_mismatch"),
            Map.entry("java/util/Arrays sort ([S)V", "bulk29_sort"),
            Map.entry("java/util/Arrays sort ([SII)V", "bulk30_sort"),
            Map.entry("java/util/Arrays copyOf ([SI)[S", "bulk31_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([SII)[S", "bulk32_copyOfRange"),
            Map.entry("java/util/Arrays fill ([II)V", "bulk33_fill"),
            Map.entry("java/util/Arrays fill ([IIII)V", "bulk34_fill"),
            Map.entry("java/util/Arrays equals ([I[I)Z", "bulk35_equals"),
            Map.entry("java/util/Arrays equals ([III[III)Z", "bulk36_equals"),
            Map.entry("java/util/Arrays hashCode ([I)I", "bulk37_hashCode"),
            Map.entry("java/util/Arrays mismatch ([I[I)I", "bulk38_mismatch"),
            Map.entry("java/util/Arrays mismatch ([III[III)I", "bulk39_mismatch"),
            Map.entry("java/util/Arrays sort ([I)V", "bulk40_sort"),
            Map.entry("java/util/Arrays sort ([III)V", "bulk41_sort"),
            Map.entry("java/util/Arrays copyOf ([II)[I", "bulk42_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([III)[I", "bulk43_copyOfRange"),
            Map.entry("java/util/Arrays fill ([JJ)V", "bulk44_fill"),
            Map.entry("java/util/Arrays fill ([JIIJ)V", "bulk45_fill"),
            Map.entry("java/util/Arrays equals ([J[J)Z", "bulk46_equals"),
            Map.entry("java/util/Arrays equals ([JII[JII)Z", "bulk47_equals"),
            Map.entry("java/util/Arrays hashCode ([J)I", "bulk48_hashCode"),
            Map.entry("java/util/Arrays mismatch ([J[J)I", "bulk49_mismatch"),
            Map.entry("java/util/Arrays mismatch ([JII[JII)I", "bulk50_mismatch"),
            Map.entry("java/util/Arrays sort ([J)V", "bulk51_sort"),
            Map.entry("java/util/Arrays sort ([JII)V", "bulk52_sort"),
            Map.entry("java/util/Arrays copyOf ([JI)[J", "bulk53_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([JII)[J", "bulk54_copyOfRange"),
            Map.entry("java/util/Arrays fill ([FF)V", "bulk55_fill"),
            Map.entry("java/util/Arrays fill ([FIIF)V", "bulk56_fill"),
            Map.entry("java/util/Arrays equals ([F[F)Z", "bulk57_equals"),
            Map.entry("java/util/Arrays equals ([FII[FII)Z", "bulk58_equals"),
            Map.entry("java/util/Arrays hashCode ([F)I", "bulk59_hashCode"),
            Map.entry("java/util/Arrays mismatch ([F[F)I", "bulk60_mismatch"),
            Map.entry("java/util/Arrays mismatch ([FII[FII)I", "bulk61_mismatch"),
            Map.entry("java/util/Arrays sort ([F)V", "bulk62_sort"),
            Map.entry("java/util/Arrays sort ([FII)V", "bulk63_sort"),
            Map.entry("java/util/Arrays copyOf ([FI)[F", "bulk64_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([FII)[F", "bulk65_copyOfRange"),
            Map.entry("java/util/Arrays fill ([DD)V", "bulk66_fill"),
            Map.entry("java/util/Arrays fill ([DIID)V", "bulk67_fill"),
            Map.entry("java/util/Arrays equals ([D[D)Z", "bulk68_equals"),
            Map.entry("java/util/Arrays equals ([DII[DII)Z", "bulk69_equals"),
            Map.entry("java/util/Arrays hashCode ([D)I", "bulk70_hashCode"),
            Map.entry("java/util/Arrays mismatch ([D[D)I", "bulk71_mismatch"),
            Map.entry("java/util/Arrays mismatch ([DII[DII)I", "bulk72_mismatch"),
            Map.entry("java/util/Arrays sort ([D)V", "bulk73_sort"),
            Map.entry("java/util/Arrays sort ([DII)V", "bulk74_sort"),
            Map.entry("java/util/Arrays copyOf ([DI)[D", "bulk75_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([DII)[D", "bulk76_copyOfRange"),
            Map.entry("java/util/Arrays fill ([ZZ)V", "bulk77_fill"),
            Map.entry("java/util/Arrays fill ([ZIIZ)V", "bulk78_fill"),
            Map.entry("java/util/Arrays equals ([Z[Z)Z", "bulk79_equals"),
            Map.entry("java/util/Arrays equals ([ZII[ZII)Z", "bulk80_equals"),
            Map.entry("java/util/Arrays hashCode ([Z)I", "bulk81_hashCode"),
            Map.entry("java/util/Arrays copyOf ([ZI)[Z", "bulk82_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([ZII)[Z", "bulk83_copyOfRange"),
            Map.entry("java/util/Arrays fill ([Ljava/lang/Object;Ljava/lang/Object;)V", "bulk84_fill"),
            Map.entry("java/util/Arrays fill ([Ljava/lang/Object;IILjava/lang/Object;)V", "bulk85_fill"),
            Map.entry("java/util/Arrays equals ([Ljava/lang/Object;[Ljava/lang/Object;)Z", "bulk86_equals"),
            Map.entry("java/util/Arrays equals ([Ljava/lang/Object;II[Ljava/lang/Object;II)Z", "bulk87_equals"),
            Map.entry("java/util/Arrays hashCode ([Ljava/lang/Object;)I", "bulk88_hashCode"),
            Map.entry("java/util/Arrays mismatch ([Ljava/lang/Object;[Ljava/lang/Object;)I", "bulk89_mismatch"),
            Map.entry("java/util/Arrays mismatch ([Ljava/lang/Object;II[Ljava/lang/Object;II)I", "bulk90_mismatch"),
            Map.entry("java/util/Arrays sort ([Ljava/lang/Object;)V", "bulk91_sort"),
            Map.entry("java/util/Arrays sort ([Ljava/lang/Object;II)V", "bulk92_sort"),
            Map.entry("java/util/Arrays copyOf ([Ljava/lang/Object;I)[Ljava/lang/Object;", "bulk93_copyOf"),
            Map.entry("java/util/Arrays copyOfRange ([Ljava/lang/Object;II)[Ljava/lang/Object;", "bulk94_copyOfRange"),
            Map.entry("java/util/Arrays sort ([Ljava/lang/Object;Ljava/util/Comparator;)V", "bulk95_sort"),
            Map.entry("java/util/Arrays sort ([Ljava/lang/Object;IILjava/util/Comparator;)V", "bulk96_sort"),
            Map.entry("java/util/Collections sort (Ljava/util/List;)V", "bulk97_sort"),
            Map.entry("java/util/Collections sort (Ljava/util/List;Ljava/util/Comparator;)V", "bulk98_sort"),
            Map.entry("java/util/List sort (Ljava/util/Comparator;)V", "bulk99_sort"),
            Map.entry("java/util/ArrayList sort (Ljava/util/Comparator;)V", "bulk100_sort"),
            Map.entry("java/util/LinkedList sort (Ljava/util/Comparator;)V", "bulk101_sort"),
            Map.entry("java/lang/String equals (Ljava/lang/Object;)Z", "bulk102_equals"),
            Map.entry("java/lang/String equalsIgnoreCase (Ljava/lang/String;)Z", "bulk103_equalsIgnoreCase"),
            Map.entry("java/lang/String contentEquals (Ljava/lang/CharSequence;)Z", "bulk104_contentEquals"),
            Map.entry("java/lang/String compareTo (Ljava/lang/String;)I", "bulk105_compareTo"),
            Map.entry("java/lang/String regionMatches (ILjava/lang/String;II)Z", "bulk106_regionMatches"),
            Map.entry("java/lang/String regionMatches (ZILjava/lang/String;II)Z", "bulk107_regionMatches"),
            Map.entry("java/lang/String startsWith (Ljava/lang/String;)Z", "bulk108_startsWith"),
            Map.entry("java/lang/String startsWith (Ljava/lang/String;I)Z", "bulk109_startsWith"),
            Map.entry("java/lang/String endsWith (Ljava/lang/String;)Z", "bulk110_endsWith"),
            Map.entry("java/lang/String toLowerCase ()Ljava/lang/String;", "bulk111_toLowerCase"),
            Map.entry("java/lang/String toUpperCase ()Ljava/lang/String;", "bulk112_toUpperCase"),
            Map.entry("java/lang/String trim ()Ljava/lang/String;", "bulk113_trim"),
            Map.entry("java/lang/String strip ()Ljava/lang/String;", "bulk114_strip"),
            Map.entry("java/lang/String stripLeading ()Ljava/lang/String;", "bulk115_stripLeading"),
            Map.entry("java/lang/String stripTrailing ()Ljava/lang/String;", "bulk116_stripTrailing"),
            Map.entry("java/lang/String toCharArray ()[C", "bulk117_toCharArray"),
            Map.entry("java/lang/String getBytes ()[B", "bulk118_getBytes"),
            Map.entry("java/lang/String isBlank ()Z", "bulk119_isBlank"),
            Map.entry("java/lang/String intern ()Ljava/lang/String;", "bulk120_intern"),
            Map.entry("java/lang/String toLowerCase (Ljava/util/Locale;)Ljava/lang/String;", "bulk121_toLowerCase"),
            Map.entry("java/lang/String toUpperCase (Ljava/util/Locale;)Ljava/lang/String;", "bulk122_toUpperCase"),
            Map.entry("java/lang/String getBytes (Ljava/nio/charset/Charset;)[B", "bulk123_getBytes"),
            Map.entry("java/lang/String getBytes (Ljava/lang/String;)[B", "bulk124_getBytes"),
            Map.entry("java/lang/String substring (I)Ljava/lang/String;", "bulk125_substring"),
            Map.entry("java/lang/String substring (II)Ljava/lang/String;", "bulk126_substring"),
            Map.entry("java/lang/String concat (Ljava/lang/String;)Ljava/lang/String;", "bulk127_concat"),
            Map.entry("java/lang/String repeat (I)Ljava/lang/String;", "bulk128_repeat"),
            Map.entry("java/lang/StringBuilder append (Ljava/lang/String;)Ljava/lang/StringBuilder;", "bulk129_append"),
            Map.entry("java/lang/StringBuilder append (Ljava/lang/CharSequence;)Ljava/lang/StringBuilder;", "bulk130_append"),
            Map.entry("java/lang/StringBuilder append (Ljava/lang/CharSequence;II)Ljava/lang/StringBuilder;", "bulk131_append"),
            Map.entry("java/lang/StringBuilder append ([C)Ljava/lang/StringBuilder;", "bulk132_append"),
            Map.entry("java/lang/StringBuilder toString ()Ljava/lang/String;", "bulk133_toString"),
            Map.entry("java/lang/StringBuilder reverse ()Ljava/lang/StringBuilder;", "bulk134_reverse"),
            Map.entry("java/lang/StringBuilder substring (I)Ljava/lang/String;", "bulk135_substring"),
            Map.entry("java/lang/StringBuilder substring (II)Ljava/lang/String;", "bulk136_substring"),
            Map.entry("java/nio/ByteBuffer get ([B)Ljava/nio/ByteBuffer;", "bulk137_get"),
            Map.entry("java/nio/ByteBuffer get ([BII)Ljava/nio/ByteBuffer;", "bulk138_get"),
            Map.entry("java/nio/ByteBuffer get (I[B)Ljava/nio/ByteBuffer;", "bulk139_get"),
            Map.entry("java/nio/ByteBuffer get (I[BII)Ljava/nio/ByteBuffer;", "bulk140_get"),
            Map.entry("java/nio/ByteBuffer put ([B)Ljava/nio/ByteBuffer;", "bulk141_put"),
            Map.entry("java/nio/ByteBuffer put ([BII)Ljava/nio/ByteBuffer;", "bulk142_put"),
            Map.entry("java/nio/ByteBuffer put (Ljava/nio/ByteBuffer;)Ljava/nio/ByteBuffer;", "bulk143_put"),
            Map.entry("java/nio/ByteBuffer put (I[B)Ljava/nio/ByteBuffer;", "bulk144_put"),
            Map.entry("java/nio/ByteBuffer put (I[BII)Ljava/nio/ByteBuffer;", "bulk145_put"),
            Map.entry("java/nio/ByteBuffer put (ILjava/nio/ByteBuffer;II)Ljava/nio/ByteBuffer;", "bulk146_put"),
            Map.entry("java/nio/ByteBuffer equals (Ljava/lang/Object;)Z", "bulk147_equals"),
            Map.entry("java/nio/ByteBuffer compareTo (Ljava/nio/ByteBuffer;)I", "bulk148_compareTo"),
            Map.entry("java/nio/ByteBuffer mismatch (Ljava/nio/ByteBuffer;)I", "bulk149_mismatch"),
            Map.entry("java/nio/ByteBuffer hashCode ()I", "bulk150_hashCode"),
            Map.entry("java/security/MessageDigest update ([B)V", "bulk151_update"),
            Map.entry("java/security/MessageDigest update ([BII)V", "bulk152_update"),
            Map.entry("java/security/MessageDigest update (Ljava/nio/ByteBuffer;)V", "bulk153_update"),
            Map.entry("javax/crypto/Mac update ([B)V", "bulk154_update"),
            Map.entry("javax/crypto/Mac update ([BII)V", "bulk155_update"),
            Map.entry("javax/crypto/Mac update (Ljava/nio/ByteBuffer;)V", "bulk156_update"),
            Map.entry("java/security/MessageDigest digest ([B)[B", "bulk157_digest"),
            Map.entry("javax/crypto/Mac doFinal ([B)[B", "bulk158_doFinal"),
            Map.entry("javax/crypto/Cipher update ([B)[B", "bulk159_update"),
            Map.entry("javax/crypto/Cipher update ([BII)[B", "bulk160_update"),
            Map.entry("javax/crypto/Cipher update ([BII[B)I", "bulk161_update"),
            Map.entry("javax/crypto/Cipher update ([BII[BI)I", "bulk162_update"),
            Map.entry("javax/crypto/Cipher update (Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)I", "bulk163_update"),
            Map.entry("javax/crypto/Cipher doFinal ([B)[B", "bulk164_doFinal"),
            Map.entry("javax/crypto/Cipher doFinal ([BII)[B", "bulk165_doFinal"),
            Map.entry("javax/crypto/Cipher doFinal ([BII[B)I", "bulk166_doFinal"),
            Map.entry("javax/crypto/Cipher doFinal ([BII[BI)I", "bulk167_doFinal"),
            Map.entry("javax/crypto/Cipher doFinal (Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)I", "bulk168_doFinal"),
            Map.entry("javax/crypto/Cipher updateAAD ([B)V", "bulk169_updateAAD"),
            Map.entry("javax/crypto/Cipher updateAAD ([BII)V", "bulk170_updateAAD"),
            Map.entry("javax/crypto/Cipher updateAAD (Ljava/nio/ByteBuffer;)V", "bulk171_updateAAD"),
            Map.entry("java/util/regex/Pattern compile (Ljava/lang/String;)Ljava/util/regex/Pattern;", "bulk172_compile"),
            Map.entry("java/util/regex/Pattern compile (Ljava/lang/String;I)Ljava/util/regex/Pattern;", "bulk173_compile"),
            Map.entry("java/util/regex/Pattern matches (Ljava/lang/String;Ljava/lang/CharSequence;)Z", "bulk174_matches"),
            Map.entry("java/util/regex/Pattern split (Ljava/lang/CharSequence;)[Ljava/lang/String;", "bulk175_split"),
            Map.entry("java/util/regex/Pattern split (Ljava/lang/CharSequence;I)[Ljava/lang/String;", "bulk176_split"),
            Map.entry("java/util/regex/Matcher matches ()Z", "bulk177_matches"),
            Map.entry("java/util/regex/Matcher lookingAt ()Z", "bulk178_lookingAt"),
            Map.entry("java/util/regex/Matcher replaceAll (Ljava/lang/String;)Ljava/lang/String;", "bulk179_replaceAll"));
    // exact-owner calls: generated by tools/cost/gen_jdkwork.py (end)


    /// Whether a JDK type, by internal name, is a `java.util.Collection` or a `java.util.Map`.
    private static final Map<String, String> JDK_KINDS = new ConcurrentHashMap<>();

    /// The classes the probe defines in the class path loader, which stay there.
    private static final Set<String> OWN = Set.of(CostProbe.class.getName(), CountingLoader.class.getName(),
            CountingLoader.class.getName() + "$Counting", CostProbe.class.getName() + "$FixedDraws",
            CostProbe.class.getName() + "$FixedDraws$Spi");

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
                case InvokeInstruction invoke when invoke.owner().asInternalName().equals(THREAD_LOCAL_RANDOM)
                        && invoke.opcode() == Opcode.INVOKESTATIC && invoke.name().equalsString("current") -> {
                    // a fixed draw for each thread, typed as the Random the calls below are moved to
                    builder.invokestatic(FIXED_RANDOM, "current", MethodTypeDesc.of(RANDOM));
                    return;
                }
                case InvokeInstruction invoke when invoke.owner().asInternalName().equals(THREAD_LOCAL_RANDOM)
                        && invoke.opcode() == Opcode.INVOKEVIRTUAL -> {
                    // ThreadLocalRandom's draws are those of java.util.Random and its RandomGenerator defaults
                    builder.invokevirtual(RANDOM, invoke.name().stringValue(), invoke.typeSymbol());
                    return;
                }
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
            if (invoke.opcode() != Opcode.INVOKESPECIAL) {
                var exact = JDK_EXACT.get(owner + " " + invoke.name().stringValue() + " " + invoke.type().stringValue());
                if (exact != null) {
                    return exact;
                }
            }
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
