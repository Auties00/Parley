package com.github.auties00.parley.fuzz;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/// Reads the parts of a fuzz input: choice bytes at its start, then a body, which may be split into packets.
///
/// Every byte string is a valid input: a choice reads one byte (zero once the input is used up) and takes it modulo
/// the number of options, so a mutation of one byte changes one choice. A sequence of packets is the body split at
/// the marker [#MARKER], which `tools/fuzz/fuzz.py` hands libFuzzer as a dictionary word, so that a mutation of one
/// packet leaves the others intact and libFuzzer can insert and remove packets.
public final class FuzzBytes {
    /// The separator of the packets of a body.
    public static final byte[] MARKER = "FUZZ-PKT".getBytes(StandardCharsets.US_ASCII);

    private final byte[] data;
    private int position;

    private FuzzBytes(byte[] data) {
        this.data = data;
    }

    /// {@return a reader of `data`, from its first byte}
    public static FuzzBytes of(byte[] data) {
        return new FuzzBytes(data);
    }

    /// {@return a choice among `count` options, read from the next byte}
    ///
    /// @param count the number of options, from 1 to 256
    public int choice(int count) {
        if (count < 1 || count > 256) {
            throw new IllegalArgumentException("count " + count);
        }
        return u8() % count;
    }

    /// {@return the next byte, unsigned, or `0` when the input is used up}
    public int u8() {
        return position < data.length ? data[position++] & 0xFF : 0;
    }

    /// {@return the next two bytes, big-endian, each `0` past the end}
    public int u16() {
        return u8() << 8 | u8();
    }

    /// {@return the bytes not read yet, a copy}
    public byte[] rest() {
        var rest = Arrays.copyOfRange(data, Math.min(position, data.length), data.length);
        position = data.length;
        return rest;
    }

    /// {@return the bytes not read yet as UTF-8 text, a malformed sequence replaced}
    public String text() {
        return new String(rest(), StandardCharsets.UTF_8);
    }

    /// {@return the bytes not read yet, split at every [#MARKER]}
    public List<byte[]> packets() {
        return split(rest());
    }

    /// {@return `body` split at every [#MARKER]; one part, `body` itself, when it holds none}
    public static List<byte[]> split(byte[] body) {
        var parts = new ArrayList<byte[]>();
        var start = 0;
        for (var i = 0; i + MARKER.length <= body.length; ) {
            if (Arrays.equals(body, i, i + MARKER.length, MARKER, 0, MARKER.length)) {
                parts.add(Arrays.copyOfRange(body, start, i));
                i += MARKER.length;
                start = i;
            } else {
                i++;
            }
        }
        parts.add(Arrays.copyOfRange(body, start, body.length));
        return parts;
    }

    /// {@return the packets joined with [#MARKER], the inverse of [#split(byte\[\])]}
    public static byte[] join(List<byte[]> packets) {
        var length = Math.max(0, packets.size() - 1) * MARKER.length;
        for (var packet : packets) {
            length += packet.length;
        }
        var out = new byte[length];
        var at = 0;
        for (var i = 0; i < packets.size(); i++) {
            if (i > 0) {
                System.arraycopy(MARKER, 0, out, at, MARKER.length);
                at += MARKER.length;
            }
            System.arraycopy(packets.get(i), 0, out, at, packets.get(i).length);
            at += packets.get(i).length;
        }
        return out;
    }
}
