package com.github.auties00.parley.harness.literals;

import java.util.List;
import java.util.Objects;

/// One row of the literal table: a value Parley must observe, copied from a source outside Parley.
///
/// The value is never read from Parley: it is the text of an RFC, a W3C or WHATWG specification, or the README, and
/// `quote` is the sentence it was copied from, so a reviewer can check it without opening Parley's code.
///
/// @param line   the line of the table the row was read from, for messages
/// @param id     a unique dotted name, such as `mdns.ttl.host`
/// @param rule   how an observed value is compared with `value`
/// @param value  the literal, as written in the table
/// @param unit   the unit of `value`
/// @param source the document and section the literal comes from, such as `RFC 6762 10`
/// @param quote  the words of the source that state the literal
/// @param check  the fully qualified name of the test class whose `literals()` factory observes the value
public record LiteralRow(int line, String id, Rule rule, String value, Unit unit, String source, String quote,
                         String check) {
    public LiteralRow {
        Objects.requireNonNull(id, "id cannot be null");
        Objects.requireNonNull(rule, "rule cannot be null");
        Objects.requireNonNull(value, "value cannot be null");
        Objects.requireNonNull(unit, "unit cannot be null");
        Objects.requireNonNull(source, "source cannot be null");
        Objects.requireNonNull(quote, "quote cannot be null");
        Objects.requireNonNull(check, "check cannot be null");
    }

    /// How an observed value is compared with the literal.
    public enum Rule {
        /// The observed value equals the literal.
        EQUALS,
        /// The observed value is strictly below the literal (a refresh before a lifetime ends).
        BELOW,
        /// The observed value is at most the literal.
        AT_MOST,
        /// The observed value is at least the literal.
        AT_LEAST,
        /// The observed value lies in `lo..hi`, both included.
        WITHIN,
        /// The observed collection holds exactly the space-separated members of the literal, in any order.
        SET,
        /// The observed list equals the space-separated members of the literal, in order.
        LIST,
        /// A cap of `value` units: driving `value - 1`, `value`, `value + 1` and `10 * value` units accepts the
        /// first `value` and refuses every later one, and never retains more than `value`.
        CAP_REFUSE,
        /// A cap of `value` units: driving the four counts of [#CAP_REFUSE] accepts every unit, drops the oldest
        /// ones beyond `value`, and never retains more than `value`.
        CAP_DROP_OLDEST,
        /// A cap of `value` units on one whole input: an input of up to `value` units is accepted whole, a larger one
        /// is refused whole and nothing of it is retained.
        CAP_REFUSE_WHOLE;

        /// {@return whether a row of this rule is driven through a [CapProbe]}
        public boolean isCap() {
            return this == CAP_REFUSE || this == CAP_DROP_OLDEST || this == CAP_REFUSE_WHOLE;
        }

        static Rule parse(String text) {
            return switch (text) {
                case "equals" -> EQUALS;
                case "below" -> BELOW;
                case "at-most" -> AT_MOST;
                case "at-least" -> AT_LEAST;
                case "within" -> WITHIN;
                case "set" -> SET;
                case "list" -> LIST;
                case "cap-refuse" -> CAP_REFUSE;
                case "cap-drop-oldest" -> CAP_DROP_OLDEST;
                case "cap-refuse-whole" -> CAP_REFUSE_WHOLE;
                default -> throw new IllegalArgumentException("unknown rule " + text);
            };
        }
    }

    /// The unit of a literal, which says how an observed value is converted before the comparison.
    public enum Unit {
        /// A plain integer, written in decimal or as `0x...`.
        INTEGER,
        /// A decimal number.
        DECIMAL,
        /// Nanoseconds; an observed [java.time.Duration] is converted.
        NANOSECONDS,
        /// Milliseconds; an observed [java.time.Duration] is converted.
        MILLISECONDS,
        /// Seconds; an observed [java.time.Duration] is converted.
        SECONDS,
        /// Bits per second.
        BITS_PER_SECOND,
        /// Bytes.
        BYTES,
        /// Text, compared exactly.
        TEXT;

        static Unit parse(String text) {
            return switch (text) {
                case "int" -> INTEGER;
                case "decimal" -> DECIMAL;
                case "ns" -> NANOSECONDS;
                case "ms" -> MILLISECONDS;
                case "s" -> SECONDS;
                case "bps" -> BITS_PER_SECOND;
                case "bytes" -> BYTES;
                case "text" -> TEXT;
                default -> throw new IllegalArgumentException("unknown unit " + text);
            };
        }
    }

    /// {@return the members of a [Rule#SET] or [Rule#LIST] literal}
    public List<String> members() {
        return value.isBlank() ? List.of() : List.of(value.trim().split("\\s+"));
    }

    /// {@return the literal as a whole number, for the numeric rules and the caps}
    public long longValue() {
        return LiteralValues.parseLong(value);
    }

    /// {@return a short name of the row for a test's display name}
    public String displayName() {
        return id + " " + rule.name().toLowerCase().replace('_', '-') + " " + value + " " + unit.name().toLowerCase()
                + " (" + source + ")";
    }
}
