package com.github.auties00.parley.harness.sdp.abnf;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/// A rule in a derivation: the rule, its span of the input and the rules derived inside it.
///
/// @param rule     the rule name as its module writes it
/// @param module   the module that defines the rule
/// @param input    the whole input, never modified
/// @param start    the first octet of the span
/// @param end      the octet after the span
/// @param children the rules derived directly inside the span, in order
public record AbnfNode(String rule, String module, byte[] input, int start, int end, List<AbnfNode> children) {
    /// Copies the children.
    public AbnfNode {
        children = List.copyOf(children);
    }

    /// {@return the text of the span, decoded as UTF-8}
    public String text() {
        return new String(Arrays.copyOfRange(input, start, end), StandardCharsets.UTF_8);
    }

    /// {@return whether this node is the rule `name`, in any case}
    public boolean is(String name) {
        return rule.equalsIgnoreCase(name);
    }

    /// {@return the first node named `name` in this subtree, this node included, in document order}
    public Optional<AbnfNode> find(String name) {
        if (is(name)) {
            return Optional.of(this);
        }
        for (var child : children) {
            var found = child.find(name);
            if (found.isPresent()) {
                return found;
            }
        }
        return Optional.empty();
    }

    /// {@return the text of the first node named `name`, if there is one}
    public Optional<String> textOf(String name) {
        return find(name).map(AbnfNode::text);
    }

    /// {@return every node named `name` in this subtree, outermost first, without looking inside a match}
    public List<AbnfNode> findAll(String name) {
        var result = new ArrayList<AbnfNode>();
        collect(name, result);
        return result;
    }

    private void collect(String name, List<AbnfNode> result) {
        if (is(name)) {
            result.add(this);
            return;
        }
        for (var child : children) {
            child.collect(name, result);
        }
    }

    /// {@return the children named `name`, directly inside this node}
    public List<AbnfNode> childrenNamed(String name) {
        return children.stream().filter(child -> child.is(name)).toList();
    }

    @Override
    public String toString() {
        return rule + "[" + text() + "]";
    }
}
