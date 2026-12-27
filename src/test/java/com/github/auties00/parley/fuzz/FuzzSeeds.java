package com.github.auties00.parley.fuzz;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/// The seeds a fuzz target class declares, by target method and file name, which [FuzzSeedWriter] writes under the
/// target's seed directory.
///
/// Each class of targets has a `static FuzzSeeds seeds()` method. A seed comes from outside Parley wherever the format
/// has one: the vectors and examples of the RFCs, typed in from their text. Where none is short enough, a seed is
/// what Parley's own writer makes, which is only an input to the fuzzer and never the definition of right: a valid
/// seed is required to be accepted and to give an output, nothing more.
public final class FuzzSeeds {
    private final Map<String, Map<String, byte[]>> seeds = new LinkedHashMap<>();

    /// Adds a seed.
    ///
    /// @param method the target method
    /// @param name   the file name; `valid-<Kind>...` for one the target must accept with an output of `<Kind>`
    /// @param bytes  the seed
    /// @return this
    public FuzzSeeds add(String method, String name, byte[] bytes) {
        if (seeds.computeIfAbsent(method, key -> new LinkedHashMap<>()).put(name, bytes.clone()) != null) {
            throw new IllegalArgumentException("two seeds " + method + "/" + name);
        }
        return this;
    }

    /// {@return the seeds, by method and name}
    public Map<String, Map<String, byte[]>> seeds() {
        return seeds;
    }

    /// {@return the bytes of hexadecimal text, white space ignored}
    public static byte[] hex(String text) {
        return HexFormat.of().parseHex(text.replaceAll("\\s", ""));
    }

    /// {@return the UTF-8 bytes of text}
    public static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /// {@return the bytes of `prefix` followed by `body`}
    public static byte[] concat(byte[]... parts) {
        var length = 0;
        for (var part : parts) {
            length += part.length;
        }
        var out = ByteBuffer.allocate(length);
        for (var part : parts) {
            out.put(part);
        }
        return out.array();
    }

    /// {@return one byte}
    public static byte[] u8(int value) {
        return new byte[]{(byte) value};
    }

    /// {@return the bytes between a buffer's position and its limit}
    public static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }
}
