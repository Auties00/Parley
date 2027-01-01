package com.github.auties00.parley.harness.trace;

/// What one direction of a trace's network does to the datagrams it carries.
///
/// Each datagram is lost with probability `lossPermille / 1000`; one that is not lost travels `delayMillis` plus a
/// uniform extra delay of up to `jitterMillis`, and with probability `reorderPermille / 1000` is held `holdMillis`
/// longer, so the datagrams sent after it overtake it; with probability `duplicatePermille / 1000` a copy travels
/// too, with a delay drawn on its own. The draws come from the link's own random source, seeded from the trace, so a
/// trace makes the same decisions for the same datagrams whenever it sends them in the same order.
///
/// @param lossPermille      the probability of a loss, in thousandths, `0..1000`
/// @param duplicatePermille the probability of a duplicate, in thousandths, `0..1000`
/// @param reorderPermille   the probability that a datagram is held back, in thousandths, `0..1000`
/// @param holdMillis        how much longer a held datagram travels, `0..1020`
/// @param delayMillis       the one-way delay, `0..255`
/// @param jitterMillis      the largest extra delay, `0..255`
public record Impairment(int lossPermille, int duplicatePermille, int reorderPermille, int holdMillis,
                         int delayMillis, int jitterMillis) {
    /// The direction that delivers every datagram once, at once.
    public static final Impairment NONE = new Impairment(0, 0, 0, 0, 0, 0);

    /// The names of the fields, in the order of the bytes of a fuzz input and of a trace file.
    static final String[] FIELDS = {"loss", "duplicate", "reorder", "hold", "delay", "jitter"};

    /// Checks the ranges.
    public Impairment {
        check("loss", lossPermille, 1000);
        check("duplicate", duplicatePermille, 1000);
        check("reorder", reorderPermille, 1000);
        check("hold", holdMillis, 1020);
        check("delay", delayMillis, 255);
        check("jitter", jitterMillis, 255);
    }

    private static void check(String name, int value, int maximum) {
        if (value < 0 || value > maximum) {
            throw new IllegalArgumentException(name + " must be in 0.." + maximum + ": " + value);
        }
    }

    /// {@return the impairment six bytes describe, one per field: a probability is the byte times 4, at most 1000;
    /// the hold is the byte times 4 milliseconds; the delay and the jitter are the byte in milliseconds}
    ///
    /// @param bytes the reader of the bytes
    static Impairment decode(com.github.auties00.parley.fuzz.FuzzBytes bytes) {
        return new Impairment(Math.min(1000, bytes.u8() * 4), Math.min(1000, bytes.u8() * 4),
                Math.min(1000, bytes.u8() * 4), bytes.u8() * 4, bytes.u8(), bytes.u8());
    }

    /// {@return the six bytes [#decode] reads this impairment from; a probability or hold that is no multiple of 4
    /// is rounded up}
    byte[] encode() {
        return new byte[]{(byte) ((lossPermille + 3) / 4), (byte) ((duplicatePermille + 3) / 4),
                (byte) ((reorderPermille + 3) / 4), (byte) ((holdMillis + 3) / 4), (byte) delayMillis,
                (byte) jitterMillis};
    }

    /// {@return the value of the field at `index` of [#FIELDS]}
    int get(int index) {
        return switch (index) {
            case 0 -> lossPermille;
            case 1 -> duplicatePermille;
            case 2 -> reorderPermille;
            case 3 -> holdMillis;
            case 4 -> delayMillis;
            case 5 -> jitterMillis;
            default -> throw new IndexOutOfBoundsException(index);
        };
    }

    /// {@return this impairment with the field at `index` of [#FIELDS] set to `value`}
    Impairment with(int index, int value) {
        var values = new int[FIELDS.length];
        for (var i = 0; i < values.length; i++) {
            values[i] = i == index ? value : get(i);
        }
        return new Impairment(values[0], values[1], values[2], values[3], values[4], values[5]);
    }

    /// {@return whether a datagram can be lost, duplicated, held or delayed}: a hold without a chance of reordering, or
    /// a chance of reordering without a hold, changes nothing
    public boolean impairs() {
        return lossPermille > 0 || duplicatePermille > 0 || reorderPermille > 0 && holdMillis > 0 || delayMillis > 0
                || jitterMillis > 0;
    }

    /// {@return the longest a datagram that is not lost travels, in milliseconds: the delay, the jitter and, when it
    /// can be held, the hold}
    public int maxTransitMillis() {
        return delayMillis + jitterMillis + (reorderPermille > 0 ? holdMillis : 0);
    }

    /// {@return the text of a trace file: each field that is not zero, as `name=value`, or `none`}
    @Override
    public String toString() {
        var text = new StringBuilder();
        for (var i = 0; i < FIELDS.length; i++) {
            if (get(i) != 0) {
                text.append(text.isEmpty() ? "" : " ").append(FIELDS[i]).append('=').append(get(i));
            }
        }
        return text.isEmpty() ? "none" : text.toString();
    }

    /// {@return the impairment the text of [#toString()] names}
    ///
    /// @param text the fields, `none` for [#NONE]
    /// @throws IllegalArgumentException if a field is unknown or out of range
    static Impairment parse(String text) {
        var impairment = NONE;
        if (text.strip().equals("none")) {
            return impairment;
        }
        for (var part : text.strip().split("\\s+")) {
            var equals = part.indexOf('=');
            if (equals < 0) {
                throw new IllegalArgumentException("not name=value: " + part);
            }
            var index = java.util.Arrays.asList(FIELDS).indexOf(part.substring(0, equals));
            if (index < 0) {
                throw new IllegalArgumentException("no such field: " + part);
            }
            impairment = impairment.with(index, Integer.parseInt(part.substring(equals + 1)));
        }
        return impairment;
    }
}
