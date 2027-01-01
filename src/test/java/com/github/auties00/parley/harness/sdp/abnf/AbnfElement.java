package com.github.auties00.parley.harness.sdp.abnf;

import java.util.ArrayList;
import java.util.List;

/// An element of an ABNF rule (RFC 5234 section 4), over octets.
sealed interface AbnfElement {
    /// `a / b / ...`: any one of the options.
    record Alt(List<AbnfElement> options) implements AbnfElement {
    }

    /// `a b ...`: the items one after another.
    record Seq(List<AbnfElement> items) implements AbnfElement {
    }

    /// `<min>*<max>item`; `max` is [Integer#MAX_VALUE] for no limit.
    record Rep(int min, int max, AbnfElement item) implements AbnfElement {
    }

    /// A rule reference: `name` as written, and the rule once bound, `null` before.
    record Ref(String name, Abnf.Rule rule) implements AbnfElement {
    }

    /// A quoted string: case-insensitive for ASCII letters unless `%s` made it sensitive (RFC 7405).
    record Text(byte[] octets, boolean caseSensitive) implements AbnfElement {
    }

    /// `%x41-5A`, one octet in the range.
    record Range(int low, int high) implements AbnfElement {
    }

    /// A prose value (`<...>`) before it is bound.
    record Prose(String text) implements AbnfElement {
    }

    /// A rule the grammar cannot define: matching it throws [UnboundRuleException].
    record Unbound(String what) implements AbnfElement {
    }

    /// Nothing: an empty alternative, which RFC 4585 writes as `/ ; empty`.
    record Empty() implements AbnfElement {
    }

    /// {@return the alternatives of `base` followed by those of `extra`}
    static AbnfElement alternatives(AbnfElement base, AbnfElement extra) {
        var options = new ArrayList<AbnfElement>();
        if (base instanceof Alt(var first)) {
            options.addAll(first);
        } else {
            options.add(base);
        }
        if (extra instanceof Alt(var second)) {
            options.addAll(second);
        } else {
            options.add(extra);
        }
        return new Alt(List.copyOf(options));
    }
}
