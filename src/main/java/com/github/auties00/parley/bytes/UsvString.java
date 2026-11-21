package com.github.auties00.parley.bytes;

import java.nio.charset.StandardCharsets;

/// The WebIDL `USVString` conversion of the strings a data channel puts on the wire: its text messages, label and
/// sub-protocol. The conversion replaces every unpaired surrogate with U+FFFD, three bytes in UTF-8, where the JDK's
/// UTF-8 encoder would write `?`, so a peer receives the bytes a browser would send.
///
/// @spec https://webidl.spec.whatwg.org/#idl-USVString Web IDL, USVString
public final class UsvString {
    /// The replacement character an unpaired surrogate becomes.
    private static final char REPLACEMENT = '\uFFFD';

    private UsvString() {
    }

    /// {@return the UTF-8 length of `value` after the conversion, without encoding it}
    ///
    /// @throws ArithmeticException if the length is above `Integer.MAX_VALUE`
    public static int utf8Length(String value) {
        // Every char is one byte plus its extra bytes; each half of a surrogate pair takes one extra, so the pair is
        // four bytes and the loop never skips an index, and an unpaired one takes two, the length of U+FFFD
        var length = value.length();
        var extra = 0L;
        for (var i = 0; i < length; i++) {
            var c = value.charAt(i);
            if (c < 0x80) {
                continue;
            }
            if (c < 0x800) {
                extra += 1;
            } else if (!Character.isSurrogate(c)) {
                extra += 2;
            } else if (Character.isHighSurrogate(c)
                    ? i + 1 < length && Character.isLowSurrogate(value.charAt(i + 1))
                    : i > 0 && Character.isHighSurrogate(value.charAt(i - 1))) {
                extra += 1;
            } else {
                extra += 2;
            }
        }
        return Math.toIntExact(length + extra);
    }

    /// {@return `value` converted to UTF-8, `length` bytes}
    ///
    /// The JDK's encoder writes one byte for an unpaired surrogate where the conversion writes three, so its output is
    /// shorter than `length` exactly when the text has one, and only that text is encoded again: a well-formed string
    /// costs one encoding and no scan.
    ///
    /// @param length the length [#utf8Length(String)] computed for `value`
    public static byte[] utf8(String value, int length) {
        var bytes = value.getBytes(StandardCharsets.UTF_8);
        return bytes.length == length ? bytes : toWellFormed(value).getBytes(StandardCharsets.UTF_8);
    }

    /// {@return `value` converted to UTF-8}
    public static byte[] utf8(String value) {
        return utf8(value, utf8Length(value));
    }

    /// {@return `value` with every unpaired surrogate replaced by U+FFFD, or `value` itself when it has none}
    public static String toWellFormed(String value) {
        var length = value.length();
        char[] chars = null;
        for (var i = 0; i < length; i++) {
            var c = value.charAt(i);
            if (!Character.isSurrogate(c)) {
                continue;
            }
            if (Character.isHighSurrogate(c) && i + 1 < length && Character.isLowSurrogate(value.charAt(i + 1))) {
                i++;
                continue;
            }
            if (chars == null) {
                chars = value.toCharArray();
            }
            chars[i] = REPLACEMENT;
        }
        return chars == null ? value : new String(chars);
    }
}
