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
/// - `System.arraycopy` visits the slots it copies.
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

    // array copies

    public static void arraycopy(Object source, int sourceIndex, Object target, int targetIndex, int length, int id) {
        WorkCounter.jdk(id, Math.max(0, length));
        System.arraycopy(source, sourceIndex, target, targetIndex, length);
    }
}
