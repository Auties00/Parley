package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.fuzz.FuzzBytes;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Random;

/// The description of one trace: the seed of its randomness, how its links deliver, what each direction of the
/// network does, and the steps a [TraceSubject] runs, each an operation of the subject followed by a move of the
/// clock.
///
/// A scenario has three forms:
///
/// - the bytes a fuzzer mutates ([#decode(byte\[\], TraceSubject)]): any bytes are a scenario, a missing byte is
///   `0`, and each byte is one choice, so a mutation of a byte changes one choice:
///
///   ```text
///   8 bytes   seed, big-endian
///   1 byte    delivery, modulo 3 (Delivery order)
///   6 bytes   forward impairment (A to B): loss, duplicate, reorder, hold, delay, jitter (Impairment#decode)
///   6 bytes   backward impairment (B to A)
///   4 bytes   per step, at most 64: operation (modulo the subject's operations), argument, advance in ms (u16)
///   ```
///
/// - the text of a trace file ([#toText(TraceSubject)], [#parse(String, TraceSubject)]), which a failing trace is
///   written as and every build replays:
///
///   ```text
///   trace ice-pair
///   seed 0x00000000000004d2
///   delivery SCHEDULED
///   forward loss=100
///   backward none
///   step advance 3 1000
///   ```
///
/// - the record itself, which [Scenario#simpler()] makes plainer when a failing trace is shrunk.
///
/// @param seed     the seed of the trace's randomness: Parley's draws ([TraceRandom]), the links' decisions and the
///                 subject's own choices
/// @param delivery how the links deliver
/// @param forward  what the direction from side A to side B does
/// @param backward what the direction from side B to side A does
/// @param steps    the steps, in order
public record Scenario(long seed, Delivery delivery, Impairment forward, Impairment backward, List<Step> steps) {
    /// The most steps a scenario has.
    public static final int MAX_STEPS = 64;

    /// The bytes of the fixed part of the byte form.
    static final int HEADER_BYTES = 8 + 1 + 6 + 6;

    /// The word a trace file starts with.
    static final String HEAD = "trace";

    /// One step: an operation of the subject, its argument, then a move of the clock.
    ///
    /// @param operation     the operation, an index into [TraceSubject#operations()]
    /// @param argument      the argument the subject reads, `0..255`
    /// @param advanceMillis how far the clock moves after the operation, in milliseconds, `0..65535`
    public record Step(int operation, int argument, int advanceMillis) {
        /// Checks the ranges.
        public Step {
            if (operation < 0 || argument < 0 || argument > 255 || advanceMillis < 0 || advanceMillis > 0xFFFF) {
                throw new IllegalArgumentException("step out of range: " + operation + " " + argument + " "
                        + advanceMillis);
            }
        }
    }

    /// Checks the steps against [#MAX_STEPS] and copies them.
    public Scenario {
        Objects.requireNonNull(delivery, "delivery");
        Objects.requireNonNull(forward, "forward");
        Objects.requireNonNull(backward, "backward");
        steps = List.copyOf(steps);
        if (steps.size() > MAX_STEPS) {
            throw new IllegalArgumentException("more than " + MAX_STEPS + " steps: " + steps.size());
        }
    }

    /// {@return the scenario that fuzz bytes describe, for a subject}
    ///
    /// @param data    the bytes; a trace file's text ([#isText(byte\[\])]) is parsed instead
    /// @param subject the subject whose operations the steps name
    /// @throws IllegalArgumentException if the bytes are a trace file's text that does not parse
    public static Scenario decode(byte[] data, TraceSubject subject) {
        if (isText(data)) {
            return parse(new String(data, StandardCharsets.UTF_8), subject);
        }
        var bytes = FuzzBytes.of(data);
        var seed = 0L;
        for (var i = 0; i < 8; i++) {
            seed = seed << 8 | bytes.u8();
        }
        var delivery = Delivery.values()[bytes.choice(Delivery.values().length)];
        var forward = Impairment.decode(bytes);
        var backward = Impairment.decode(bytes);
        var steps = new ArrayList<Step>();
        var operations = subject.operations().size();
        for (var offset = HEADER_BYTES; offset < data.length && steps.size() < MAX_STEPS; offset += 4) {
            steps.add(new Step(bytes.u8() % operations, bytes.u8(), bytes.u16()));
        }
        return new Scenario(seed, delivery, forward, backward, steps);
    }

    /// {@return the bytes [#decode(byte\[\], TraceSubject)] reads this scenario from}
    public byte[] encode() {
        var out = new ByteArrayOutputStream();
        for (var shift = 56; shift >= 0; shift -= 8) {
            out.write((int) (seed >>> shift));
        }
        out.write(delivery.ordinal());
        out.writeBytes(forward.encode());
        out.writeBytes(backward.encode());
        for (var step : steps) {
            out.write(step.operation());
            out.write(step.argument());
            out.write(step.advanceMillis() >>> 8);
            out.write(step.advanceMillis());
        }
        return out.toByteArray();
    }

    /// {@return a random scenario of up to `maxSteps` steps, mostly over a mildly impaired network}
    ///
    /// @param random   the source of the choices
    /// @param subject  the subject whose operations the steps name
    /// @param maxSteps the most steps, `1..64`
    public static Scenario random(Random random, TraceSubject subject, int maxSteps) {
        return random(random, subject, maxSteps, false);
    }

    /// {@return a random scenario of up to `maxSteps` steps; a calm one impairs neither direction and draws its steps
    /// from [TraceSubject#calmOperations()] only, so the rules that judge every datagram only where nothing is lost,
    /// repeated or cut judge all of it}
    ///
    /// @param random   the source of the choices
    /// @param subject  the subject whose operations the steps name
    /// @param maxSteps the most steps, `1..64`
    /// @param calm     whether the scenario is calm
    /// @throws IllegalArgumentException if `calm` is set and the subject has no calm operation
    public static Scenario random(Random random, TraceSubject subject, int maxSteps, boolean calm) {
        var delivery = Delivery.values()[random.nextInt(Delivery.values().length)];
        var steps = new ArrayList<Step>();
        var count = 1 + random.nextInt(Math.min(MAX_STEPS, maxSteps));
        int[] advances = {0, 10, 50, 200, 1_000, 5_000, 30_000};
        var calmOperations = subject.calmOperations().stream().mapToInt(subject.operations()::indexOf).toArray();
        if (calm && calmOperations.length == 0) {
            throw new IllegalArgumentException(subject.name() + " has no calm operation");
        }
        for (var i = 0; i < count; i++) {
            var operation = calm ? calmOperations[random.nextInt(calmOperations.length)]
                    : random.nextInt(subject.operations().size());
            steps.add(new Step(operation, random.nextInt(256), advances[random.nextInt(advances.length)]));
        }
        if (calm) {
            return new Scenario(random.nextLong(), delivery, Impairment.NONE, Impairment.NONE, steps);
        }
        return new Scenario(random.nextLong(), delivery, randomImpairment(random), randomImpairment(random), steps);
    }

    private static Impairment randomImpairment(Random random) {
        if (random.nextBoolean()) {
            return Impairment.NONE;
        }
        return new Impairment(
                random.nextBoolean() ? 0 : 4 * random.nextInt(64),
                random.nextBoolean() ? 0 : 4 * random.nextInt(26),
                random.nextBoolean() ? 0 : 4 * random.nextInt(51),
                4 * random.nextInt(256),
                random.nextBoolean() ? 0 : random.nextInt(101),
                random.nextBoolean() ? 0 : random.nextInt(51));
    }

    /// {@return whether `data` is the text of a trace file rather than fuzz bytes}
    public static boolean isText(byte[] data) {
        var head = (HEAD + " ").getBytes(StandardCharsets.US_ASCII);
        if (data.length < head.length) {
            return false;
        }
        for (var i = 0; i < head.length; i++) {
            if (data[i] != head[i]) {
                return false;
            }
        }
        return true;
    }

    /// {@return the text of the trace file of this scenario for `subject`}
    ///
    /// @param subject the subject whose operations the steps name
    public String toText(TraceSubject subject) {
        var text = new StringBuilder(HEAD).append(' ').append(subject.name()).append('\n');
        text.append("seed 0x").append(HexFormat.of().toHexDigits(seed)).append('\n');
        text.append("delivery ").append(delivery).append('\n');
        text.append("forward ").append(forward).append('\n');
        text.append("backward ").append(backward).append('\n');
        for (var step : steps) {
            text.append("step ").append(subject.operations().get(step.operation())).append(' ')
                    .append(step.argument()).append(' ').append(step.advanceMillis()).append('\n');
        }
        return text.toString();
    }

    /// {@return the scenario of a trace file's text; lines starting with `#` are comments}
    ///
    /// @param text    the text
    /// @param subject the subject the file must name, whose operations its steps name
    /// @throws IllegalArgumentException if the text names another subject, an unknown operation or a value out of
    ///                                  range, or lacks a line
    public static Scenario parse(String text, TraceSubject subject) {
        var lines = text.lines().map(String::strip).filter(line -> !line.isEmpty() && !line.startsWith("#")).toList();
        if (lines.isEmpty() || !lines.getFirst().equals(HEAD + " " + subject.name())) {
            throw new IllegalArgumentException("a trace of " + subject.name() + " starts with \"" + HEAD + " "
                    + subject.name() + "\"");
        }
        Long seed = null;
        Delivery delivery = null;
        Impairment forward = null;
        Impairment backward = null;
        var steps = new ArrayList<Step>();
        for (var line : lines.subList(1, lines.size())) {
            var parts = line.split("\\s+", 2);
            var value = parts.length < 2 ? "" : parts[1];
            switch (parts[0]) {
                case "seed" -> seed = Long.parseUnsignedLong(value.startsWith("0x") ? value.substring(2) : value,
                        value.startsWith("0x") ? 16 : 10);
                case "delivery" -> delivery = Delivery.valueOf(value);
                case "forward" -> forward = Impairment.parse(value);
                case "backward" -> backward = Impairment.parse(value);
                case "step" -> {
                    var fields = value.split("\\s+");
                    if (fields.length != 3) {
                        throw new IllegalArgumentException("a step is: step <operation> <argument> <advance ms>: "
                                + line);
                    }
                    var operation = subject.operations().indexOf(fields[0]);
                    if (operation < 0) {
                        throw new IllegalArgumentException(subject.name() + " has no operation " + fields[0]);
                    }
                    steps.add(new Step(operation, Integer.parseInt(fields[1]), Integer.parseInt(fields[2])));
                }
                default -> throw new IllegalArgumentException("unknown line: " + line);
            }
        }
        if (seed == null || delivery == null || forward == null || backward == null) {
            throw new IllegalArgumentException("a trace names its seed, delivery, forward and backward");
        }
        return new Scenario(seed, delivery, forward, backward, steps);
    }

    /// {@return the impairment of a side's outgoing direction}
    ///
    /// @param from the sending side
    public Impairment impairment(Side from) {
        return from == Side.A ? forward : backward;
    }

    /// {@return plainer scenarios to try when shrinking a failure, the plainest first, each lighter by [#weight()]}
    ///
    /// The candidates drop runs of steps (halves, then quarters, down to single steps), clear an impairment, then
    /// one of its fields, deliver [Delivery#SCHEDULED], zero or halve a step's argument and its move of the clock,
    /// and halve an impairment's fields. The seed is kept: it is what the failure was found with.
    public List<Scenario> simpler() {
        var candidates = new LinkedHashSet<Scenario>();
        for (var chunk = Math.max(1, steps.size() / 2); chunk >= 1; chunk /= 2) {
            for (var start = 0; start < steps.size(); start += chunk) {
                var kept = new ArrayList<>(steps.subList(0, start));
                kept.addAll(steps.subList(Math.min(steps.size(), start + chunk), steps.size()));
                candidates.add(withSteps(kept));
            }
            if (chunk == 1) {
                break;
            }
        }
        candidates.add(new Scenario(seed, delivery, Impairment.NONE, backward, steps));
        candidates.add(new Scenario(seed, delivery, forward, Impairment.NONE, steps));
        for (var field = 0; field < Impairment.FIELDS.length; field++) {
            candidates.add(new Scenario(seed, delivery, forward.with(field, 0), backward, steps));
            candidates.add(new Scenario(seed, delivery, forward, backward.with(field, 0), steps));
        }
        candidates.add(new Scenario(seed, Delivery.SCHEDULED, forward, backward, steps));
        for (var i = 0; i < steps.size(); i++) {
            var step = steps.get(i);
            for (var argument : new int[]{0, step.argument() / 2}) {
                candidates.add(withStep(i, new Step(step.operation(), argument, step.advanceMillis())));
            }
            for (var advance : new int[]{0, step.advanceMillis() / 2}) {
                candidates.add(withStep(i, new Step(step.operation(), step.argument(), advance)));
            }
        }
        for (var field = 0; field < Impairment.FIELDS.length; field++) {
            candidates.add(new Scenario(seed, delivery, forward.with(field, half(forward.get(field), field)),
                    backward, steps));
            candidates.add(new Scenario(seed, delivery, forward, backward.with(field, half(backward.get(field),
                    field)), steps));
        }
        var weight = weight();
        return candidates.stream().filter(candidate -> candidate.weight() < weight).toList();
    }

    /// {@return half a field's value, kept a multiple of 4 for the fields the byte form counts in fours}
    private static int half(int value, int field) {
        var half = value / 2;
        return field <= 3 ? half / 4 * 4 : half;
    }

    private Scenario withSteps(List<Step> kept) {
        return new Scenario(seed, delivery, forward, backward, kept);
    }

    private Scenario withStep(int index, Step step) {
        var changed = new ArrayList<>(steps);
        changed.set(index, step);
        return withSteps(changed);
    }

    /// {@return what shrinking makes smaller: first the steps, then the choices that are not the plainest, then how
    /// far they are from it}
    public long weight() {
        long nonPlain = delivery == Delivery.SCHEDULED ? 0 : 1;
        long distance = delivery.ordinal();
        for (var impairment : List.of(forward, backward)) {
            for (var field = 0; field < Impairment.FIELDS.length; field++) {
                nonPlain += impairment.get(field) == 0 ? 0 : 1;
                distance += impairment.get(field);
            }
        }
        for (var step : steps) {
            nonPlain += (step.argument() == 0 ? 0 : 1) + (step.advanceMillis() == 0 ? 0 : 1);
            distance += step.argument() + step.advanceMillis();
        }
        return steps.size() * 1_000_000_000_000L + nonPlain * 1_000_000_000L + distance;
    }
}
