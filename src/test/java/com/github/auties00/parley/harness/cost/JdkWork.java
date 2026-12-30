package com.github.auties00.parley.harness.cost;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.RandomAccess;
import java.util.Set;
import java.util.function.Predicate;

/// The JDK methods whose cost grows with the size of what they work on, and the counted calls the [CountingLoader]
/// puts in place of the library's calls of them: each counts, as [WorkCounter#jdk(int, long)] of the calling method,
/// the elements, characters or array slots the JDK method visits, then makes the call.
///
/// The [WorkCounter] ticks only in the library's own bytecode, so without these a quadratic made of JDK work (an
/// `ArrayList.add(0, x)` or a `List.contains` per input unit) would add no tick. The weights are the JDK's documented
/// costs, never Parley's:
/// - a positional insert or removal of a `RandomAccess` list shifts the elements after the index (`ArrayList` is
///   backed by an array, per its class documentation); in a sequential list it walks from the nearer end, as
///   `LinkedList` documents;
/// - `contains`, `indexOf`, `remove(Object)` and `removeIf` of a list or queue visit its elements; of a `Set` they
///   do not (a hash or tree lookup), so a `Set` weighs nothing;
/// - a `String` or `StringBuilder` search, split or replacement visits the characters from where it starts;
/// - `System.arraycopy` visits the slots it copies;
/// - the bulk methods of `Arrays` (`fill`, `equals`, `hashCode`, `mismatch`, `copyOf`, `copyOfRange`) visit the
///   elements of their range, and `sort` (of `Arrays`, `Collections` and `List`) makes n log n comparisons, the
///   performance its documentation states;
/// - a `ByteBuffer` bulk `get` or `put`, `equals`, `compareTo`, `mismatch` or `hashCode` visits the bytes it moves or
///   compares;
/// - `String` comparisons (`equals`, `equalsIgnoreCase`, `contentEquals`, `compareTo`, `regionMatches`, `startsWith`,
///   `endsWith`) visit the characters they compare, and its copies and conversions (`substring`, `concat`, `repeat`,
///   `toLowerCase`, `trim`, `getBytes`, ...) the characters they make; `hashCode` is left out, since a `String` caches
///   it and counting it on every call would make a repeated lookup look quadratic;
/// - a `StringBuilder` `append` of a sequence, `toString`, `reverse` or `substring` visits the characters it copies;
/// - an update or final step of a `MessageDigest`, `Mac` or `Cipher` visits the bytes it is given;
/// - `Pattern.compile`, `Pattern.matches` and `split`, and a `Matcher`'s `matches`, `lookingAt` and `replaceAll`, visit
///   the pattern or their input; `Matcher.find` is left out, since a loop of finds visits each character once and
///   counting the whole region per call would make a linear scan look quadratic.
///
/// The bulk methods, from `Arrays` on, count as [WorkCounter#bulk(int, long)], a counter of their own (`jdk-bulk`),
/// so the `jdk-work` figures keep the meaning their approved baselines were measured with.
///
/// The class is loaded by the [CountingLoader], like [WorkCounter], and is not instrumented itself.
public final class JdkWork {
    private JdkWork() {
        throw new AssertionError();
    }

    /// {@return the elements a search of `collection` visits: its size, or 0 for a `Set` or anything else}
    static long searched(Object collection) {
        if (collection instanceof Set<?>) {
            return 0;
        }
        return collection instanceof Collection<?> elements ? elements.size() : 0;
    }

    /// {@return the elements an insert or removal at `index` of `list` moves or walks over}
    static long positional(Object list, int index) {
        if (!(list instanceof List<?> elements)) {
            return 0;
        }
        var size = elements.size();
        var after = Math.max(0, size - index);
        return list instanceof RandomAccess ? after : Math.min(Math.max(0, index), after);
    }

    // List and Collection methods; the receiver's static type is a type of java.util, so these casts hold

    @SuppressWarnings("unchecked")
    public static void listAddAt(Object list, int index, Object element, int id) {
        WorkCounter.jdk(id, positional(list, index));
        ((List<Object>) list).add(index, element);
    }

    public static Object listRemoveAt(Object list, int index, int id) {
        WorkCounter.jdk(id, positional(list, index));
        return ((List<?>) list).remove(index);
    }

    @SuppressWarnings("unchecked")
    public static boolean listAddAllAt(Object list, int index, Collection<?> elements, int id) {
        WorkCounter.jdk(id, positional(list, index) + elements.size());
        return ((List<Object>) list).addAll(index, elements);
    }

    public static Object listGet(Object list, int index, int id) {
        if (!(list instanceof RandomAccess)) {
            WorkCounter.jdk(id, positional(list, index));
        }
        return ((List<?>) list).get(index);
    }

    public static int indexOf(Object list, Object element, int id) {
        WorkCounter.jdk(id, searched(list));
        return ((List<?>) list).indexOf(element);
    }

    public static int lastIndexOf(Object list, Object element, int id) {
        WorkCounter.jdk(id, searched(list));
        return ((List<?>) list).lastIndexOf(element);
    }

    public static boolean contains(Object collection, Object element, int id) {
        WorkCounter.jdk(id, searched(collection));
        return ((Collection<?>) collection).contains(element);
    }

    public static boolean removeElement(Object collection, Object element, int id) {
        WorkCounter.jdk(id, searched(collection));
        return ((Collection<?>) collection).remove(element);
    }

    public static boolean containsAll(Object collection, Collection<?> elements, int id) {
        WorkCounter.jdk(id, Math.max(1, searched(collection)) * elements.size());
        return ((Collection<?>) collection).containsAll(elements);
    }

    public static boolean removeAll(Object collection, Collection<?> elements, int id) {
        WorkCounter.jdk(id, ((Collection<?>) collection).size() * Math.max(1, searched(elements)));
        return ((Collection<?>) collection).removeAll(elements);
    }

    public static boolean retainAll(Object collection, Collection<?> elements, int id) {
        WorkCounter.jdk(id, ((Collection<?>) collection).size() * Math.max(1, searched(elements)));
        return ((Collection<?>) collection).retainAll(elements);
    }

    @SuppressWarnings("unchecked")
    public static boolean removeIf(Object collection, Predicate<?> filter, int id) {
        WorkCounter.jdk(id, ((Collection<?>) collection).size());
        return ((Collection<Object>) collection).removeIf((Predicate<Object>) filter);
    }

    public static boolean containsValue(Object map, Object value, int id) {
        WorkCounter.jdk(id, ((Map<?, ?>) map).size());
        return ((Map<?, ?>) map).containsValue(value);
    }

    // String searches, splits and replacements

    public static int stringIndexOf(String text, String part, int id) {
        WorkCounter.jdk(id, text.length());
        return text.indexOf(part);
    }

    public static int stringIndexOfFrom(String text, String part, int from, int id) {
        WorkCounter.jdk(id, Math.max(0, text.length() - Math.max(0, from)));
        return text.indexOf(part, from);
    }

    public static int stringIndexOfChar(String text, int character, int id) {
        WorkCounter.jdk(id, text.length());
        return text.indexOf(character);
    }

    public static int stringIndexOfCharFrom(String text, int character, int from, int id) {
        WorkCounter.jdk(id, Math.max(0, text.length() - Math.max(0, from)));
        return text.indexOf(character, from);
    }

    public static int stringLastIndexOf(String text, String part, int id) {
        WorkCounter.jdk(id, text.length());
        return text.lastIndexOf(part);
    }

    public static int stringLastIndexOfChar(String text, int character, int id) {
        WorkCounter.jdk(id, text.length());
        return text.lastIndexOf(character);
    }

    public static boolean stringContains(String text, CharSequence part, int id) {
        WorkCounter.jdk(id, text.length());
        return text.contains(part);
    }

    public static String[] stringSplit(String text, String regex, int id) {
        WorkCounter.jdk(id, text.length());
        return text.split(regex);
    }

    public static String[] stringSplitLimit(String text, String regex, int limit, int id) {
        WorkCounter.jdk(id, text.length());
        return text.split(regex, limit);
    }

    public static String stringReplace(String text, CharSequence target, CharSequence replacement, int id) {
        WorkCounter.jdk(id, text.length());
        return text.replace(target, replacement);
    }

    public static String stringReplaceChar(String text, char target, char replacement, int id) {
        WorkCounter.jdk(id, text.length());
        return text.replace(target, replacement);
    }

    public static String stringReplaceAll(String text, String regex, String replacement, int id) {
        WorkCounter.jdk(id, text.length());
        return text.replaceAll(regex, replacement);
    }

    public static String stringReplaceFirst(String text, String regex, String replacement, int id) {
        WorkCounter.jdk(id, text.length());
        return text.replaceFirst(regex, replacement);
    }

    public static boolean stringMatches(String text, String regex, int id) {
        WorkCounter.jdk(id, text.length());
        return text.matches(regex);
    }

    // StringBuilder edits in the middle and searches

    public static StringBuilder builderInsertString(StringBuilder builder, int offset, String text, int id) {
        WorkCounter.jdk(id, Math.max(0, builder.length() - offset) + (text == null ? 4 : text.length()));
        return builder.insert(offset, text);
    }

    public static StringBuilder builderInsertChar(StringBuilder builder, int offset, char character, int id) {
        WorkCounter.jdk(id, Math.max(0, builder.length() - offset));
        return builder.insert(offset, character);
    }

    public static StringBuilder builderDeleteCharAt(StringBuilder builder, int index, int id) {
        WorkCounter.jdk(id, Math.max(0, builder.length() - index));
        return builder.deleteCharAt(index);
    }

    public static StringBuilder builderDelete(StringBuilder builder, int start, int end, int id) {
        WorkCounter.jdk(id, Math.max(0, builder.length() - start));
        return builder.delete(start, end);
    }

    public static int builderIndexOf(StringBuilder builder, String part, int id) {
        WorkCounter.jdk(id, builder.length());
        return builder.indexOf(part);
    }

    /// {@return the length of an array, or 0 for `null`; reads the length without allocating}
    static long len(Object array) {
        return array == null ? 0 : java.lang.reflect.Array.getLength(array);
    }

    /// {@return the elements of the range from `from` to `to`, or 0 for an empty or inverted one}
    static long span(int from, int to) {
        return Math.max(0, (long) to - from);
    }

    /// {@return the comparisons a sort of `n` elements makes: `n` times the bits of `n`, the n log n of the JDK's
    /// documented sort performance}
    static long sorted(long n) {
        return n <= 1 ? Math.max(0, n) : n * (64 - Long.numberOfLeadingZeros(n));
    }

    // array copies

    public static void arraycopy(Object source, int sourceIndex, Object target, int targetIndex, int length, int id) {
        WorkCounter.jdk(id, Math.max(0, length));
        System.arraycopy(source, sourceIndex, target, targetIndex, length);
    }

    // bulk calls: generated by tools/cost/gen_jdkwork.py (begin)
    public static void bulk0_fill(byte[] a, byte v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk1_fill(byte[] a, int from, int to, byte v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk2_equals(byte[] a, byte[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk3_equals(byte[] a, int af, int at, byte[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk4_hashCode(byte[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static int bulk5_mismatch(byte[] a, byte[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    public static int bulk6_mismatch(byte[] a, int af, int at, byte[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    public static void bulk7_sort(byte[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    public static void bulk8_sort(byte[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    public static byte[] bulk9_copyOf(byte[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static byte[] bulk10_copyOfRange(byte[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    public static void bulk11_fill(char[] a, char v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk12_fill(char[] a, int from, int to, char v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk13_equals(char[] a, char[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk14_equals(char[] a, int af, int at, char[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk15_hashCode(char[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static int bulk16_mismatch(char[] a, char[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    public static int bulk17_mismatch(char[] a, int af, int at, char[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    public static void bulk18_sort(char[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    public static void bulk19_sort(char[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    public static char[] bulk20_copyOf(char[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static char[] bulk21_copyOfRange(char[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    public static void bulk22_fill(short[] a, short v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk23_fill(short[] a, int from, int to, short v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk24_equals(short[] a, short[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk25_equals(short[] a, int af, int at, short[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk26_hashCode(short[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static int bulk27_mismatch(short[] a, short[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    public static int bulk28_mismatch(short[] a, int af, int at, short[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    public static void bulk29_sort(short[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    public static void bulk30_sort(short[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    public static short[] bulk31_copyOf(short[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static short[] bulk32_copyOfRange(short[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    public static void bulk33_fill(int[] a, int v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk34_fill(int[] a, int from, int to, int v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk35_equals(int[] a, int[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk36_equals(int[] a, int af, int at, int[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk37_hashCode(int[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static int bulk38_mismatch(int[] a, int[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    public static int bulk39_mismatch(int[] a, int af, int at, int[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    public static void bulk40_sort(int[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    public static void bulk41_sort(int[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    public static int[] bulk42_copyOf(int[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static int[] bulk43_copyOfRange(int[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    public static void bulk44_fill(long[] a, long v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk45_fill(long[] a, int from, int to, long v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk46_equals(long[] a, long[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk47_equals(long[] a, int af, int at, long[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk48_hashCode(long[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static int bulk49_mismatch(long[] a, long[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    public static int bulk50_mismatch(long[] a, int af, int at, long[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    public static void bulk51_sort(long[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    public static void bulk52_sort(long[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    public static long[] bulk53_copyOf(long[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static long[] bulk54_copyOfRange(long[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    public static void bulk55_fill(float[] a, float v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk56_fill(float[] a, int from, int to, float v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk57_equals(float[] a, float[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk58_equals(float[] a, int af, int at, float[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk59_hashCode(float[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static int bulk60_mismatch(float[] a, float[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    public static int bulk61_mismatch(float[] a, int af, int at, float[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    public static void bulk62_sort(float[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    public static void bulk63_sort(float[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    public static float[] bulk64_copyOf(float[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static float[] bulk65_copyOfRange(float[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    public static void bulk66_fill(double[] a, double v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk67_fill(double[] a, int from, int to, double v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk68_equals(double[] a, double[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk69_equals(double[] a, int af, int at, double[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk70_hashCode(double[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static int bulk71_mismatch(double[] a, double[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    public static int bulk72_mismatch(double[] a, int af, int at, double[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    public static void bulk73_sort(double[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    public static void bulk74_sort(double[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    public static double[] bulk75_copyOf(double[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static double[] bulk76_copyOfRange(double[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    public static void bulk77_fill(boolean[] a, boolean v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    public static void bulk78_fill(boolean[] a, int from, int to, boolean v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    public static boolean bulk79_equals(boolean[] a, boolean[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    public static boolean bulk80_equals(boolean[] a, int af, int at, boolean[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    public static int bulk81_hashCode(boolean[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    public static boolean[] bulk82_copyOf(boolean[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return java.util.Arrays.copyOf(a, n);
    }

    public static boolean[] bulk83_copyOfRange(boolean[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return java.util.Arrays.copyOfRange(a, from, to);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk84_fill(Object[] a, Object v, int id) {
        WorkCounter.bulk(id, len(a));
        java.util.Arrays.fill(a, v);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk85_fill(Object[] a, int from, int to, Object v, int id) {
        WorkCounter.bulk(id, span(from, to));
        java.util.Arrays.fill(a, from, to, v);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static boolean bulk86_equals(Object[] a, Object[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.equals(a, b);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static boolean bulk87_equals(Object[] a, int af, int at, Object[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.equals(a, af, at, b, bf, bt);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static int bulk88_hashCode(Object[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return java.util.Arrays.hashCode(a);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static int bulk89_mismatch(Object[] a, Object[] b, int id) {
        WorkCounter.bulk(id, Math.min(len(a), len(b)));
        return java.util.Arrays.mismatch(a, b);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static int bulk90_mismatch(Object[] a, int af, int at, Object[] b, int bf, int bt, int id) {
        WorkCounter.bulk(id, Math.min(span(af, at), span(bf, bt)));
        return java.util.Arrays.mismatch(a, af, at, b, bf, bt);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk91_sort(Object[] a, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort(a);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk92_sort(Object[] a, int from, int to, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort(a, from, to);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static Object[] bulk93_copyOf(Object[] a, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, Math.min(len(a), n)));
        return (Object[]) java.util.Arrays.copyOf(a, n);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static Object[] bulk94_copyOfRange(Object[] a, int from, int to, int id) {
        WorkCounter.bulk(id, span(from, to));
        return (Object[]) java.util.Arrays.copyOfRange(a, from, to);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk95_sort(Object[] a, java.util.Comparator c, int id) {
        WorkCounter.bulk(id, sorted(len(a)));
        java.util.Arrays.sort((Object[]) a, (java.util.Comparator) c);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk96_sort(Object[] a, int from, int to, java.util.Comparator c, int id) {
        WorkCounter.bulk(id, sorted(span(from, to)));
        java.util.Arrays.sort((Object[]) a, from, to, (java.util.Comparator) c);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk97_sort(java.util.List l, int id) {
        WorkCounter.bulk(id, sorted(l.size()));
        java.util.Collections.sort((java.util.List) l);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk98_sort(java.util.List l, java.util.Comparator c, int id) {
        WorkCounter.bulk(id, sorted(l.size()));
        java.util.Collections.sort((java.util.List) l, (java.util.Comparator) c);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk99_sort(Object r, java.util.Comparator c, int id) {
        WorkCounter.bulk(id, sorted(((java.util.List<?>) r).size()));
        ((java.util.List) r).sort((java.util.Comparator) c);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk100_sort(Object r, java.util.Comparator c, int id) {
        WorkCounter.bulk(id, sorted(((java.util.List<?>) r).size()));
        ((java.util.List) r).sort((java.util.Comparator) c);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    public static void bulk101_sort(Object r, java.util.Comparator c, int id) {
        WorkCounter.bulk(id, sorted(((java.util.List<?>) r).size()));
        ((java.util.List) r).sort((java.util.Comparator) c);
    }

    public static boolean bulk102_equals(String r, Object o, int id) {
        WorkCounter.bulk(id, o instanceof String s ? Math.min(r.length(), s.length()) : 0);
        return r.equals(o);
    }

    public static boolean bulk103_equalsIgnoreCase(String r, String o, int id) {
        WorkCounter.bulk(id, o == null ? 0 : Math.min(r.length(), o.length()));
        return r.equalsIgnoreCase(o);
    }

    public static boolean bulk104_contentEquals(String r, CharSequence o, int id) {
        WorkCounter.bulk(id, o == null ? 0 : Math.min(r.length(), o.length()));
        return r.contentEquals(o);
    }

    public static int bulk105_compareTo(String r, String o, int id) {
        WorkCounter.bulk(id, Math.min(r.length(), o.length()));
        return r.compareTo(o);
    }

    public static boolean bulk106_regionMatches(String r, int to, String o, int oo, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.regionMatches(to, o, oo, n);
    }

    public static boolean bulk107_regionMatches(String r, boolean ic, int to, String o, int oo, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.regionMatches(ic, to, o, oo, n);
    }

    public static boolean bulk108_startsWith(String r, String p, int id) {
        WorkCounter.bulk(id, p.length());
        return r.startsWith(p);
    }

    public static boolean bulk109_startsWith(String r, String p, int at, int id) {
        WorkCounter.bulk(id, p.length());
        return r.startsWith(p, at);
    }

    public static boolean bulk110_endsWith(String r, String p, int id) {
        WorkCounter.bulk(id, p.length());
        return r.endsWith(p);
    }

    public static String bulk111_toLowerCase(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.toLowerCase();
    }

    public static String bulk112_toUpperCase(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.toUpperCase();
    }

    public static String bulk113_trim(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.trim();
    }

    public static String bulk114_strip(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.strip();
    }

    public static String bulk115_stripLeading(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.stripLeading();
    }

    public static String bulk116_stripTrailing(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.stripTrailing();
    }

    public static char[] bulk117_toCharArray(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.toCharArray();
    }

    public static byte[] bulk118_getBytes(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.getBytes();
    }

    public static boolean bulk119_isBlank(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.isBlank();
    }

    public static String bulk120_intern(String r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.intern();
    }

    public static String bulk121_toLowerCase(String r, java.util.Locale l, int id) {
        WorkCounter.bulk(id, r.length());
        return r.toLowerCase(l);
    }

    public static String bulk122_toUpperCase(String r, java.util.Locale l, int id) {
        WorkCounter.bulk(id, r.length());
        return r.toUpperCase(l);
    }

    public static byte[] bulk123_getBytes(String r, java.nio.charset.Charset c, int id) {
        WorkCounter.bulk(id, r.length());
        return r.getBytes(c);
    }

    public static byte[] bulk124_getBytes(String r, String c, int id) throws Exception {
        WorkCounter.bulk(id, r.length());
        return r.getBytes(c);
    }

    public static String bulk125_substring(String r, int b, int id) {
        WorkCounter.bulk(id, Math.max(0, r.length() - b));
        return r.substring(b);
    }

    public static String bulk126_substring(String r, int b, int e, int id) {
        WorkCounter.bulk(id, span(b, e));
        return r.substring(b, e);
    }

    public static String bulk127_concat(String r, String o, int id) {
        WorkCounter.bulk(id, r.length() + o.length());
        return r.concat(o);
    }

    public static String bulk128_repeat(String r, int n, int id) {
        WorkCounter.bulk(id, (long) r.length() * Math.max(0, n));
        return r.repeat(n);
    }

    public static StringBuilder bulk129_append(StringBuilder r, String s, int id) {
        WorkCounter.bulk(id, s == null ? 4 : s.length());
        return r.append(s);
    }

    public static StringBuilder bulk130_append(StringBuilder r, CharSequence s, int id) {
        WorkCounter.bulk(id, s == null ? 4 : s.length());
        return r.append(s);
    }

    public static StringBuilder bulk131_append(StringBuilder r, CharSequence s, int b, int e, int id) {
        WorkCounter.bulk(id, span(b, e));
        return r.append(s, b, e);
    }

    public static StringBuilder bulk132_append(StringBuilder r, char[] s, int id) {
        WorkCounter.bulk(id, len(s));
        return r.append(s);
    }

    public static String bulk133_toString(StringBuilder r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.toString();
    }

    public static StringBuilder bulk134_reverse(StringBuilder r, int id) {
        WorkCounter.bulk(id, r.length());
        return r.reverse();
    }

    public static String bulk135_substring(StringBuilder r, int b, int id) {
        WorkCounter.bulk(id, Math.max(0, r.length() - b));
        return r.substring(b);
    }

    public static String bulk136_substring(StringBuilder r, int b, int e, int id) {
        WorkCounter.bulk(id, span(b, e));
        return r.substring(b, e);
    }

    public static java.nio.ByteBuffer bulk137_get(java.nio.ByteBuffer r, byte[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return r.get(a);
    }

    public static java.nio.ByteBuffer bulk138_get(java.nio.ByteBuffer r, byte[] a, int o, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.get(a, o, n);
    }

    public static java.nio.ByteBuffer bulk139_get(java.nio.ByteBuffer r, int i, byte[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return r.get(i, a);
    }

    public static java.nio.ByteBuffer bulk140_get(java.nio.ByteBuffer r, int i, byte[] a, int o, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.get(i, a, o, n);
    }

    public static java.nio.ByteBuffer bulk141_put(java.nio.ByteBuffer r, byte[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return r.put(a);
    }

    public static java.nio.ByteBuffer bulk142_put(java.nio.ByteBuffer r, byte[] a, int o, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.put(a, o, n);
    }

    public static java.nio.ByteBuffer bulk143_put(java.nio.ByteBuffer r, java.nio.ByteBuffer s, int id) {
        WorkCounter.bulk(id, s.remaining());
        return r.put(s);
    }

    public static java.nio.ByteBuffer bulk144_put(java.nio.ByteBuffer r, int i, byte[] a, int id) {
        WorkCounter.bulk(id, len(a));
        return r.put(i, a);
    }

    public static java.nio.ByteBuffer bulk145_put(java.nio.ByteBuffer r, int i, byte[] a, int o, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.put(i, a, o, n);
    }

    public static java.nio.ByteBuffer bulk146_put(java.nio.ByteBuffer r, int i, java.nio.ByteBuffer s, int o, int n, int id) {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.put(i, s, o, n);
    }

    public static boolean bulk147_equals(java.nio.ByteBuffer r, Object o, int id) {
        WorkCounter.bulk(id, o instanceof java.nio.ByteBuffer b ? Math.min(r.remaining(), b.remaining()) : 0);
        return r.equals(o);
    }

    public static int bulk148_compareTo(java.nio.ByteBuffer r, java.nio.ByteBuffer o, int id) {
        WorkCounter.bulk(id, Math.min(r.remaining(), o.remaining()));
        return r.compareTo(o);
    }

    public static int bulk149_mismatch(java.nio.ByteBuffer r, java.nio.ByteBuffer o, int id) {
        WorkCounter.bulk(id, Math.min(r.remaining(), o.remaining()));
        return r.mismatch(o);
    }

    public static int bulk150_hashCode(java.nio.ByteBuffer r, int id) {
        WorkCounter.bulk(id, r.remaining());
        return r.hashCode();
    }

    public static void bulk151_update(java.security.MessageDigest r, byte[] a, int id) throws Exception {
        WorkCounter.bulk(id, len(a));
        r.update(a);
    }

    public static void bulk152_update(java.security.MessageDigest r, byte[] a, int o, int n, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        r.update(a, o, n);
    }

    public static void bulk153_update(java.security.MessageDigest r, java.nio.ByteBuffer s, int id) throws Exception {
        WorkCounter.bulk(id, s.remaining());
        r.update(s);
    }

    public static void bulk154_update(javax.crypto.Mac r, byte[] a, int id) throws Exception {
        WorkCounter.bulk(id, len(a));
        r.update(a);
    }

    public static void bulk155_update(javax.crypto.Mac r, byte[] a, int o, int n, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        r.update(a, o, n);
    }

    public static void bulk156_update(javax.crypto.Mac r, java.nio.ByteBuffer s, int id) throws Exception {
        WorkCounter.bulk(id, s.remaining());
        r.update(s);
    }

    public static byte[] bulk157_digest(java.security.MessageDigest r, byte[] a, int id) throws Exception {
        WorkCounter.bulk(id, len(a));
        return r.digest(a);
    }

    public static byte[] bulk158_doFinal(javax.crypto.Mac r, byte[] a, int id) throws Exception {
        WorkCounter.bulk(id, len(a));
        return r.doFinal(a);
    }

    public static byte[] bulk159_update(javax.crypto.Cipher r, byte[] a, int id) throws Exception {
        WorkCounter.bulk(id, len(a));
        return r.update(a);
    }

    public static byte[] bulk160_update(javax.crypto.Cipher r, byte[] a, int o, int n, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.update(a, o, n);
    }

    public static int bulk161_update(javax.crypto.Cipher r, byte[] a, int o, int n, byte[] out, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.update(a, o, n, out);
    }

    public static int bulk162_update(javax.crypto.Cipher r, byte[] a, int o, int n, byte[] out, int oo, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.update(a, o, n, out, oo);
    }

    public static int bulk163_update(javax.crypto.Cipher r, java.nio.ByteBuffer s, java.nio.ByteBuffer out, int id) throws Exception {
        WorkCounter.bulk(id, s.remaining());
        return r.update(s, out);
    }

    public static byte[] bulk164_doFinal(javax.crypto.Cipher r, byte[] a, int id) throws Exception {
        WorkCounter.bulk(id, len(a));
        return r.doFinal(a);
    }

    public static byte[] bulk165_doFinal(javax.crypto.Cipher r, byte[] a, int o, int n, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.doFinal(a, o, n);
    }

    public static int bulk166_doFinal(javax.crypto.Cipher r, byte[] a, int o, int n, byte[] out, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.doFinal(a, o, n, out);
    }

    public static int bulk167_doFinal(javax.crypto.Cipher r, byte[] a, int o, int n, byte[] out, int oo, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        return r.doFinal(a, o, n, out, oo);
    }

    public static int bulk168_doFinal(javax.crypto.Cipher r, java.nio.ByteBuffer s, java.nio.ByteBuffer out, int id) throws Exception {
        WorkCounter.bulk(id, s.remaining());
        return r.doFinal(s, out);
    }

    public static void bulk169_updateAAD(javax.crypto.Cipher r, byte[] a, int id) throws Exception {
        WorkCounter.bulk(id, len(a));
        r.updateAAD(a);
    }

    public static void bulk170_updateAAD(javax.crypto.Cipher r, byte[] a, int o, int n, int id) throws Exception {
        WorkCounter.bulk(id, Math.max(0, n));
        r.updateAAD(a, o, n);
    }

    public static void bulk171_updateAAD(javax.crypto.Cipher r, java.nio.ByteBuffer s, int id) throws Exception {
        WorkCounter.bulk(id, s.remaining());
        r.updateAAD(s);
    }

    public static java.util.regex.Pattern bulk172_compile(String p, int id) {
        WorkCounter.bulk(id, p.length());
        return java.util.regex.Pattern.compile(p);
    }

    public static java.util.regex.Pattern bulk173_compile(String p, int f, int id) {
        WorkCounter.bulk(id, p.length());
        return java.util.regex.Pattern.compile(p, f);
    }

    public static boolean bulk174_matches(String p, CharSequence s, int id) {
        WorkCounter.bulk(id, p.length() + s.length());
        return java.util.regex.Pattern.matches(p, s);
    }

    public static String[] bulk175_split(Object r, CharSequence s, int id) {
        WorkCounter.bulk(id, s.length());
        return ((java.util.regex.Pattern) r).split(s);
    }

    public static String[] bulk176_split(Object r, CharSequence s, int l, int id) {
        WorkCounter.bulk(id, s.length());
        return ((java.util.regex.Pattern) r).split(s, l);
    }

    public static boolean bulk177_matches(Object r, int id) {
        WorkCounter.bulk(id, ((java.util.regex.Matcher) r).regionEnd() - ((java.util.regex.Matcher) r).regionStart());
        return ((java.util.regex.Matcher) r).matches();
    }

    public static boolean bulk178_lookingAt(Object r, int id) {
        WorkCounter.bulk(id, ((java.util.regex.Matcher) r).regionEnd() - ((java.util.regex.Matcher) r).regionStart());
        return ((java.util.regex.Matcher) r).lookingAt();
    }

    public static String bulk179_replaceAll(Object r, String s, int id) {
        WorkCounter.bulk(id, ((java.util.regex.Matcher) r).regionEnd() - ((java.util.regex.Matcher) r).regionStart());
        return ((java.util.regex.Matcher) r).replaceAll(s);
    }
    // bulk calls: generated by tools/cost/gen_jdkwork.py (end)

}
