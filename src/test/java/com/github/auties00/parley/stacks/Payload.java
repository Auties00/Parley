package com.github.auties00.parley.stacks;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

/// One data channel message of a stacks test: text (sent with the string PPIDs of RFC 8831 section 8) or binary, and
/// its bytes.
///
/// The bytes of a generated payload depend only on its size and a salt, so a message names the case and position it
/// was sent from, and a message delivered to the wrong channel, twice or from an earlier channel on the same stream
/// tells itself apart.
///
/// @param text whether the message is text
/// @param data the bytes, UTF-8 for text
record Payload(boolean text, byte[] data) {
    /// {@return a text payload}
    static Payload text(String value) {
        return new Payload(true, value.getBytes(StandardCharsets.UTF_8));
    }

    /// {@return a binary payload}
    static Payload binary(byte[] value) {
        return new Payload(false, value);
    }

    /// {@return a payload of `size` bytes whose content depends on `salt`: printable ASCII for text, every byte value
    /// for binary}
    ///
    /// Each byte is drawn from the SplitMix64 finalizer of the salt and the byte's position, so every bit of the salt
    /// reaches every byte and two salts give unrelated contents; a mix that let only some bits of the salt reach a
    /// byte made payloads of nearby salts equal.
    static Payload generated(boolean text, int size, int salt) {
        var data = new byte[size];
        for (var index = 0; index < size; index++) {
            var mixed = splitMix(((long) salt << 32) | (index & 0xFFFFFFFFL));
            data[index] = text ? (byte) (0x21 + Math.floorMod(mixed, 94L)) : (byte) (mixed >>> 56);
        }
        return new Payload(text, data);
    }

    /// {@return the SplitMix64 finalizer of `value` (Steele, Lea and Flood, "Fast splittable pseudorandom number
    /// generators", 2014)}
    private static long splitMix(long value) {
        var z = value + 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    /// {@return the lowercase hexadecimal SHA-256 of the bytes}
    String sha256() {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }

    /// {@return the payload as the protocol's `kind` and `data` fields}
    String[] fields() {
        return new String[]{"kind", text ? "text" : "binary", "data", StackDriver.bytes(data)};
    }

    /// {@return whether a message a driver reported is this payload: same kind, length and SHA-256}
    boolean matches(StackDriver.Event message) {
        return message.get("kind").equals(text ? "text" : "binary")
                && Integer.parseInt(message.get("len")) == data.length
                && message.get("sha256").equals(sha256());
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Payload(var otherText, var otherData) && otherText == text
                && Arrays.equals(otherData, data);
    }

    @Override
    public int hashCode() {
        return Boolean.hashCode(text) * 31 + Arrays.hashCode(data);
    }

    @Override
    public String toString() {
        return (text ? "text" : "binary") + "[" + data.length + " bytes, sha256 " + sha256().substring(0, 12) + "]";
    }
}
