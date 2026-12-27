package com.github.auties00.parley.harness.literals;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Compares an observed value with the literal of a row, after converting it to the row's unit.
///
/// The conversion is exact: a [Duration] of 1,500 ms observed against a literal in seconds compares as 1.5, never
/// rounded, so a value that is close but not equal fails.
final class LiteralValues {
    private LiteralValues() {
        throw new AssertionError("LiteralValues cannot be instantiated");
    }

    /// {@return a literal integer, decimal, `0x` hexadecimal or `0b` binary, with `_` separators allowed}
    static long parseLong(String text) {
        var clean = text.trim().replace("_", "");
        if (clean.startsWith("0x") || clean.startsWith("0X")) {
            return Long.parseLong(clean.substring(2), 16);
        }
        if (clean.startsWith("0b") || clean.startsWith("0B")) {
            return Long.parseLong(clean.substring(2), 2);
        }
        return Long.parseLong(clean);
    }

    /// {@return a literal number as an exact decimal}
    static BigDecimal parseDecimal(String text) {
        var clean = text.trim().replace("_", "");
        if (clean.startsWith("0x") || clean.startsWith("0X") || clean.startsWith("0b") || clean.startsWith("0B")) {
            return BigDecimal.valueOf(parseLong(clean));
        }
        return new BigDecimal(clean);
    }

    /// Fails unless `observed` satisfies the rule of `row`.
    static void check(LiteralRow row, Object observed) {
        Objects.requireNonNull(observed, () -> row.id() + ": the probe observed null");
        var value = unwrap(observed);
        switch (row.rule()) {
            case EQUALS -> {
                if (row.unit() == LiteralRow.Unit.TEXT) {
                    assertEquals(row.value(), String.valueOf(value), () -> message(row, value));
                } else {
                    var expected = parseDecimal(row.value());
                    var actual = number(row, value);
                    assertEquals(0, expected.compareTo(actual), () -> message(row, actual));
                }
            }
            case BELOW -> {
                var actual = number(row, value);
                assertTrue(actual.compareTo(parseDecimal(row.value())) < 0, () -> message(row, actual));
            }
            case AT_MOST -> {
                var actual = number(row, value);
                assertTrue(actual.compareTo(parseDecimal(row.value())) <= 0, () -> message(row, actual));
            }
            case AT_LEAST -> {
                var actual = number(row, value);
                assertTrue(actual.compareTo(parseDecimal(row.value())) >= 0, () -> message(row, actual));
            }
            case WITHIN -> {
                var bounds = row.value().split("\\.\\.");
                if (bounds.length != 2) {
                    fail(row.id() + ": a within literal is lo..hi, not " + row.value());
                }
                var actual = number(row, value);
                assertTrue(actual.compareTo(parseDecimal(bounds[0])) >= 0
                        && actual.compareTo(parseDecimal(bounds[1])) <= 0, () -> message(row, actual));
            }
            case SET -> {
                var expected = new TreeSet<>(normalise(row, row.members()));
                var actual = new TreeSet<>(normalise(row, members(row, value)));
                var missing = new TreeSet<>(expected);
                missing.removeAll(actual);
                var extra = new TreeSet<>(actual);
                extra.removeAll(expected);
                assertTrue(missing.isEmpty() && extra.isEmpty(), () -> row.id() + " (" + row.source() + "): missing "
                        + missing + ", not in the source " + extra);
            }
            case LIST -> assertEquals(normalise(row, row.members()), normalise(row, members(row, value)),
                    () -> message(row, value));
            case CAP_REFUSE, CAP_DROP_OLDEST, CAP_REFUSE_WHOLE -> fail(row.id() + ": a cap row is driven through a CapProbe");
        }
    }

    /// {@return `value` without an [Optional] or primitive optional around it}
    private static Object unwrap(Object value) {
        return switch (value) {
            case Optional<?> optional -> optional.orElseThrow(() -> new AssertionError("the probe observed an empty optional"));
            case OptionalInt optional -> optional.orElseThrow(() -> new AssertionError("the probe observed an empty optional"));
            case OptionalLong optional -> optional.orElseThrow(() -> new AssertionError("the probe observed an empty optional"));
            case OptionalDouble optional -> optional.orElseThrow(() -> new AssertionError("the probe observed an empty optional"));
            default -> value;
        };
    }

    /// {@return an observed number or duration in the unit of `row`}
    static BigDecimal number(LiteralRow row, Object value) {
        return switch (value) {
            case Duration duration -> {
                var nanos = BigDecimal.valueOf(duration.getSeconds()).movePointRight(9)
                        .add(BigDecimal.valueOf(duration.getNano()));
                yield switch (row.unit()) {
                    case NANOSECONDS -> nanos;
                    case MILLISECONDS -> nanos.movePointLeft(6);
                    case SECONDS -> nanos.movePointLeft(9);
                    default -> throw new AssertionError(row.id() + ": a duration observed for a literal in "
                            + row.unit());
                };
            }
            case Integer number -> BigDecimal.valueOf(number);
            case Long number -> BigDecimal.valueOf(number);
            case Short number -> BigDecimal.valueOf(number);
            case Byte number -> BigDecimal.valueOf(number);
            case Double number -> new BigDecimal(Double.toString(number));
            case Float number -> new BigDecimal(Float.toString(number));
            case BigDecimal number -> number;
            default -> throw new AssertionError(row.id() + ": observed " + value.getClass().getName()
                    + ", which is no number");
        };
    }

    private static List<String> members(LiteralRow row, Object value) {
        if (!(value instanceof Collection<?> collection)) {
            throw new AssertionError(row.id() + ": a set or list literal needs a collection, observed " + value);
        }
        var members = new ArrayList<String>(collection.size());
        for (var member : collection) {
            members.add(String.valueOf(member));
        }
        return members;
    }

    /// {@return members as text, numbers in canonical decimal so `0x10` and `16` compare equal}
    private static List<String> normalise(LiteralRow row, List<String> members) {
        if (row.unit() == LiteralRow.Unit.TEXT) {
            return members;
        }
        var normalised = new ArrayList<String>(members.size());
        for (var member : members) {
            normalised.add(parseDecimal(member).stripTrailingZeros().toPlainString());
        }
        return normalised;
    }

    private static String message(LiteralRow row, Object actual) {
        return row.id() + " (" + row.source() + ": \"" + row.quote() + "\"): observed " + actual + ", the source says "
                + row.rule().name().toLowerCase().replace('_', '-') + " " + row.value() + " "
                + row.unit().name().toLowerCase();
    }
}
