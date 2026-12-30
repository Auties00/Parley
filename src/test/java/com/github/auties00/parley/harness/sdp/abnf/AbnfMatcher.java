package com.github.auties00.parley.harness.sdp.abnf;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;

/// Matches one input, a run of octets, against the rules of an [Abnf].
///
/// ABNF is not a parsing expression grammar: an alternation matches whatever any of its options matches, and a
/// repetition any count in its range. The matcher therefore computes, for an element at a position, the set of every
/// position where a match can end, memoised per rule and position, which decides membership exactly for any grammar
/// without left recursion (a left-recursive rule throws). [#derive(Abnf.Rule)] then builds one derivation of a whole
/// match: options are taken in the order written, a repetition takes as many items as still let the rest match, and
/// an earlier item of a concatenation takes the longest span that still lets the rest match. So an optional element
/// is present whenever the input allows it (RFC 8839's `[SP rel-addr]` takes `raddr` where it stands).
public final class AbnfMatcher {
    private static final int[] NONE = new int[0];

    private final byte[] input;

    /// The end positions of a rule by start position; an entry in progress holds `null`.
    private final Map<Abnf.Rule, Map<Integer, int[]>> memo = new IdentityHashMap<>();

    AbnfMatcher(byte[] input) {
        this.input = input;
    }

    /// {@return whether the whole input is one `rule`}
    ///
    /// @throws UnboundRuleException if deciding it needs a rule the grammar cannot define
    public boolean matchesWhole(Abnf.Rule rule) {
        return contains(ends(new AbnfElement.Ref(rule.name(), rule), 0), input.length);
    }

    /// {@return every position where a match of `rule` from `start` can end}
    public int[] ends(Abnf.Rule rule, int start) {
        return ends(new AbnfElement.Ref(rule.name(), rule), start);
    }

    /// {@return a derivation of the whole input as `rule`, if the input is one}
    ///
    /// @throws UnboundRuleException if deciding it needs a rule the grammar cannot define
    public Optional<AbnfNode> derive(Abnf.Rule rule) {
        var ref = new AbnfElement.Ref(rule.name(), rule);
        if (!contains(ends(ref, 0), input.length)) {
            return Optional.empty();
        }
        var nodes = new ArrayList<AbnfNode>();
        if (!derive(ref, 0, input.length, nodes)) {
            throw new IllegalStateException("a match of " + rule + " has no derivation");
        }
        return Optional.of(nodes.getFirst());
    }

    /// {@return the positions a match of `element` from `start` can end at, in increasing order}
    private int[] ends(AbnfElement element, int start) {
        return switch (element) {
            case AbnfElement.Text text -> text(text, start) ? new int[]{start + text.octets().length} : NONE;
            case AbnfElement.Range range -> start < input.length && (input[start] & 0xFF) >= range.low()
                    && (input[start] & 0xFF) <= range.high() ? new int[]{start + 1} : NONE;
            case AbnfElement.Empty _ -> new int[]{start};
            case AbnfElement.Alt alt -> {
                var all = new TreeSet<Integer>();
                for (var option : alt.options()) {
                    for (var end : ends(option, start)) {
                        all.add(end);
                    }
                }
                yield toArray(all);
            }
            case AbnfElement.Seq seq -> sequenceEnds(seq.items(), 0, new int[]{start});
            case AbnfElement.Rep rep -> repetitionEnds(rep, start);
            case AbnfElement.Ref ref -> ruleEnds(ref.rule(), start);
            case AbnfElement.Unbound unbound -> throw new UnboundRuleException(unbound.what());
            case AbnfElement.Prose prose -> throw new UnboundRuleException(prose.text());
        };
    }

    private int[] ruleEnds(Abnf.Rule rule, int start) {
        var byStart = memo.computeIfAbsent(rule, _ -> new HashMap<>());
        if (byStart.containsKey(start)) {
            var known = byStart.get(start);
            if (known == null) {
                throw new IllegalStateException("left recursion through " + rule);
            }
            return known;
        }
        byStart.put(start, null);
        var result = ends(rule.body(), start);
        byStart.put(start, result);
        return result;
    }

    /// {@return the ends of `items` from index `from`, starting at each of `starts`}
    private int[] sequenceEnds(List<AbnfElement> items, int from, int[] starts) {
        var frontier = starts;
        for (var i = from; i < items.size() && frontier.length > 0; i++) {
            var next = new TreeSet<Integer>();
            for (var position : frontier) {
                for (var end : ends(items.get(i), position)) {
                    next.add(end);
                }
            }
            frontier = toArray(next);
        }
        return frontier;
    }

    private int[] repetitionEnds(AbnfElement.Rep rep, int start) {
        var results = new TreeSet<Integer>();
        var seen = new TreeSet<Integer>();
        if (rep.min() == 0) {
            results.add(start);
            seen.add(start);
        }
        var frontier = new int[]{start};
        var count = 0;
        while (count < rep.max() && frontier.length > 0) {
            var next = new TreeSet<Integer>();
            for (var position : frontier) {
                for (var end : ends(rep.item(), position)) {
                    next.add(end);
                }
            }
            count++;
            if (count >= rep.min()) {
                results.addAll(next);
                next.removeAll(seen);
                seen.addAll(next);
            }
            frontier = toArray(next);
        }
        return toArray(results);
    }

    private boolean text(AbnfElement.Text text, int start) {
        var octets = text.octets();
        if (start + octets.length > input.length) {
            return false;
        }
        for (var i = 0; i < octets.length; i++) {
            var expected = octets[i] & 0xFF;
            var actual = input[start + i] & 0xFF;
            if (expected == actual) {
                continue;
            }
            if (text.caseSensitive() || !isLetter(expected) || (expected | 0x20) != (actual | 0x20)) {
                return false;
            }
        }
        return true;
    }

    /// Derives `element` over exactly `[start, end)`, appending the nodes of the rules it passes to `out`.
    private boolean derive(AbnfElement element, int start, int end, List<AbnfNode> out) {
        switch (element) {
            case AbnfElement.Text _, AbnfElement.Range _, AbnfElement.Empty _ -> {
                return contains(ends(element, start), end);
            }
            case AbnfElement.Ref ref -> {
                if (!contains(ruleEnds(ref.rule(), start), end)) {
                    return false;
                }
                var children = new ArrayList<AbnfNode>();
                if (!derive(ref.rule().body(), start, end, children)) {
                    return false;
                }
                out.add(new AbnfNode(ref.rule().name(), ref.rule().module(), input, start, end, children));
                return true;
            }
            case AbnfElement.Alt alt -> {
                for (var option : alt.options()) {
                    if (contains(ends(option, start), end)) {
                        return derive(option, start, end, out);
                    }
                }
                return false;
            }
            case AbnfElement.Seq seq -> {
                return deriveSequence(seq.items(), 0, start, end, out);
            }
            case AbnfElement.Rep rep -> {
                return deriveRepetition(rep.item(), rep.min(), rep.max(), start, end, out);
            }
            case AbnfElement.Unbound unbound -> throw new UnboundRuleException(unbound.what());
            case AbnfElement.Prose prose -> throw new UnboundRuleException(prose.text());
        }
    }

    private boolean deriveSequence(List<AbnfElement> items, int index, int start, int end, List<AbnfNode> out) {
        if (index == items.size()) {
            return start == end;
        }
        var candidates = ends(items.get(index), start);
        for (var i = candidates.length - 1; i >= 0; i--) {
            var split = candidates[i];
            if (split > end || !contains(sequenceEnds(items, index + 1, new int[]{split}), end)) {
                continue;
            }
            var mark = out.size();
            if (derive(items.get(index), start, split, out)
                    && deriveSequence(items, index + 1, split, end, out)) {
                return true;
            }
            out.subList(mark, out.size()).clear();
        }
        return false;
    }

    private boolean deriveRepetition(AbnfElement item, int min, int max, int start, int end, List<AbnfNode> out) {
        if (start == end && min == 0) {
            return true;
        }
        if (max == 0) {
            return false;
        }
        var candidates = ends(item, start);
        for (var i = candidates.length - 1; i >= 0; i--) {
            var split = candidates[i];
            if (split > end || split == start && min == 0) {
                continue;
            }
            var rest = new AbnfElement.Rep(Math.max(0, min - 1), max == Integer.MAX_VALUE ? max : max - 1, item);
            if (!contains(split == end ? new int[]{split} : repetitionEnds(rest, split), end)
                    || split == end && rest.min() > 0 && !contains(repetitionEnds(rest, split), end)) {
                continue;
            }
            var mark = out.size();
            if (derive(item, start, split, out) && deriveRepetition(item, rest.min(), rest.max(), split, end, out)) {
                return true;
            }
            out.subList(mark, out.size()).clear();
        }
        return false;
    }

    private static boolean isLetter(int c) {
        return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
    }

    private static boolean contains(int[] sorted, int value) {
        return Arrays.binarySearch(sorted, value) >= 0;
    }

    private static int[] toArray(TreeSet<Integer> values) {
        var result = new int[values.size()];
        var i = 0;
        for (var value : values) {
            result[i++] = value;
        }
        return result;
    }
}
