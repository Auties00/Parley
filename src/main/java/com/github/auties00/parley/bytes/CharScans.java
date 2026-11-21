package com.github.auties00.parley.bytes;

/// The character checks the SDP, JSEP and media models run on every token they build or parse, as index loops: a
/// `String.chars()` stream allocates its spliterator and pipeline on each call, which escape analysis does not remove
/// on these paths, and each negotiation round and trickled candidate runs the checks on every value it holds.
public final class CharScans {
    private CharScans() {
    }

    /// {@return whether `value` holds a character [Character#isWhitespace(char)] accepts}
    public static boolean hasWhitespace(String value) {
        for (var index = 0; index < value.length(); index++) {
            if (Character.isWhitespace(value.charAt(index))) {
                return true;
            }
        }
        return false;
    }

    /// {@return whether `value` holds a character [Character#isISOControl(char)] accepts, a line break included}
    public static boolean hasControl(String value) {
        for (var index = 0; index < value.length(); index++) {
            if (Character.isISOControl(value.charAt(index))) {
                return true;
            }
        }
        return false;
    }

    /// {@return whether every character of `value` is an ASCII decimal digit; `true` for an empty `value`}
    public static boolean isDecimalDigits(String value) {
        for (var index = 0; index < value.length(); index++) {
            var c = value.charAt(index);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    /// {@return whether every character of `value` is an ASCII hexadecimal digit in either case; `true` for an empty
    /// `value`}
    public static boolean isHexDigits(String value) {
        for (var index = 0; index < value.length(); index++) {
            var c = value.charAt(index);
            if ((c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F')) {
                return false;
            }
        }
        return true;
    }
}
