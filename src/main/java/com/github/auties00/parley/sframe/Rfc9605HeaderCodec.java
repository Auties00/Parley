package com.github.auties00.parley.sframe;

/// The SFrame header of RFC 9605 section 4.3, shortest form only.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.3 RFC 9605 section 4.3: SFrame Header
final class Rfc9605HeaderCodec implements SFrameHeaderCodec {
    /// The single instance.
    static final Rfc9605HeaderCodec INSTANCE = new Rfc9605HeaderCodec();

    /// The config byte and two eight-byte values.
    private static final int MAX_LENGTH = 17;

    /// The extended-KID flag `X` of the config byte.
    private static final int EXTENDED_KID = 0x80;

    /// The extended-CTR flag `Y` of the config byte.
    private static final int EXTENDED_CTR = 0x08;

    private Rfc9605HeaderCodec() {
    }

    @Override
    public int maxLength() {
        return MAX_LENGTH;
    }

    @Override
    public int encodedLength(long keyId, long counter) {
        return 1 + extendedLength(keyId) + extendedLength(counter);
    }

    @Override
    public int encode(long keyId, long counter, byte[] buffer, int offset) {
        var kidLength = extendedLength(keyId);
        var ctrLength = extendedLength(counter);
        var config = (kidLength == 0 ? (int) keyId << 4 : EXTENDED_KID | (kidLength - 1) << 4)
                | (ctrLength == 0 ? (int) counter : EXTENDED_CTR | (ctrLength - 1));
        buffer[offset] = (byte) config;
        write(keyId, kidLength, buffer, offset + 1);
        write(counter, ctrLength, buffer, offset + 1 + kidLength);
        return 1 + kidLength + ctrLength;
    }

    @Override
    public int decodedLength(byte[] buffer, int offset, int available) {
        if (available < 1) {
            return -1;
        }
        var config = buffer[offset] & 0xFF;
        var kidLength = (config & EXTENDED_KID) != 0 ? (config >>> 4 & 0x07) + 1 : 0;
        var ctrLength = (config & EXTENDED_CTR) != 0 ? (config & 0x07) + 1 : 0;
        var length = 1 + kidLength + ctrLength;
        if (length > available) {
            return -1;
        }
        if (kidLength != 0 && !shortest(buffer, offset + 1, kidLength)) {
            return -1;
        }
        if (ctrLength != 0 && !shortest(buffer, offset + 1 + kidLength, ctrLength)) {
            return -1;
        }
        return length;
    }

    @Override
    public long keyId(byte[] buffer, int offset) {
        var config = buffer[offset] & 0xFF;
        if ((config & EXTENDED_KID) == 0) {
            return config >>> 4 & 0x07;
        }
        return read(buffer, offset + 1, (config >>> 4 & 0x07) + 1);
    }

    @Override
    public long counter(byte[] buffer, int offset) {
        var config = buffer[offset] & 0xFF;
        if ((config & EXTENDED_CTR) == 0) {
            return config & 0x07;
        }
        var kidLength = (config & EXTENDED_KID) != 0 ? (config >>> 4 & 0x07) + 1 : 0;
        return read(buffer, offset + 1 + kidLength, (config & 0x07) + 1);
    }

    /// {@return the bytes `value` takes after the config byte: none from 0 to 7, else its shortest big-endian form}
    private static int extendedLength(long value) {
        if (value >= 0 && value < 8) {
            return 0;
        }
        return (Long.SIZE - Long.numberOfLeadingZeros(value) + 7) >>> 3;
    }

    /// {@return whether the `length`-byte value at `offset` is in its shortest extended form: no leading zero byte,
    /// and at least 8 when it is one byte}
    private static boolean shortest(byte[] buffer, int offset, int length) {
        var first = buffer[offset] & 0xFF;
        return length == 1 ? first >= 8 : first != 0;
    }

    /// Writes the low `length` bytes of `value` big-endian from `offset`.
    private static void write(long value, int length, byte[] buffer, int offset) {
        for (var index = length - 1; index >= 0; index--) {
            buffer[offset + index] = (byte) value;
            value >>>= 8;
        }
    }

    /// {@return the `length`-byte big-endian value at `offset`}
    private static long read(byte[] buffer, int offset, int length) {
        var value = 0L;
        for (var index = 0; index < length; index++) {
            value = value << 8 | buffer[offset + index] & 0xFF;
        }
        return value;
    }

    @Override
    public String toString() {
        return "SFrameHeaderCodec.rfc9605()";
    }
}
