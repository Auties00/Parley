package com.github.auties00.parley.dtls;

import java.io.ByteArrayOutputStream;

/// Reads and rewrites the fields of a DTLS `ClientHello` body by the layout of the RFCs, independently of the
/// handshake code: the cookie of DTLS 1.2 (RFC 6347 section 4.2.1), the `cookie` extension of DTLS 1.3 (RFC 8446
/// section 4.2.2, RFC 9147 section 5.3) and the random.
///
/// ```text
/// client_version(2) random(32) session_id<0..32> cookie<0..2^8-1> cipher_suites<2..2^16-2>
/// compression_methods<1..2^8-1> extensions<0..2^16-1>
/// ```
final class ClientHelloBodies {
    /// The `cookie` extension (RFC 8446 section 4.2).
    static final int COOKIE_EXTENSION = 44;

    /// The offset of the random.
    static final int RANDOM_OFFSET = 2;

    private ClientHelloBodies() {
        throw new AssertionError("ClientHelloBodies cannot be instantiated");
    }

    /// The parsed layout of a body: where each field starts.
    ///
    /// @param body       the body
    /// @param cookie     the offset of the cookie's length byte
    /// @param extensions the offset of the extensions' 16-bit length, or the end when there are none
    private record Layout(byte[] body, int cookie, int extensions) {
        /// {@return the layout of a body}
        static Layout of(byte[] body) {
            var offset = RANDOM_OFFSET + 32;
            offset += 1 + (body[offset] & 0xFF);
            var cookie = offset;
            offset += 1 + (body[offset] & 0xFF);
            offset += 2 + u16(body, offset);
            offset += 1 + (body[offset] & 0xFF);
            return new Layout(body, cookie, offset);
        }
    }

    /// {@return the DTLS 1.2 cookie field}
    ///
    /// @param body the body
    static byte[] cookie12(byte[] body) {
        var layout = Layout.of(body);
        var length = body[layout.cookie()] & 0xFF;
        var cookie = new byte[length];
        System.arraycopy(body, layout.cookie() + 1, cookie, 0, length);
        return cookie;
    }

    /// {@return a copy of the body with another DTLS 1.2 cookie}
    ///
    /// @param body   the body
    /// @param cookie the cookie
    static byte[] withCookie12(byte[] body, byte[] cookie) {
        var layout = Layout.of(body);
        var out = new ByteArrayOutputStream();
        out.write(body, 0, layout.cookie());
        out.write(cookie.length);
        out.writeBytes(cookie);
        var after = layout.cookie() + 1 + (body[layout.cookie()] & 0xFF);
        out.write(body, after, body.length - after);
        return out.toByteArray();
    }

    /// {@return the data of the DTLS 1.3 `cookie` extension's `cookie<1..2^16-1>`, or `null` when there is none}
    ///
    /// @param body the body
    static byte[] cookie13(byte[] body) {
        var data = extension(body, COOKIE_EXTENSION);
        if (data == null) {
            return null;
        }
        var cookie = new byte[u16(data, 0)];
        System.arraycopy(data, 2, cookie, 0, cookie.length);
        return cookie;
    }

    /// {@return a copy of the body whose `cookie` extension carries another cookie}
    ///
    /// @param body   the body, which must carry the extension
    /// @param cookie the cookie
    static byte[] withCookie13(byte[] body, byte[] cookie) {
        var data = new byte[2 + cookie.length];
        data[0] = (byte) (cookie.length >>> 8);
        data[1] = (byte) cookie.length;
        System.arraycopy(cookie, 0, data, 2, cookie.length);
        return withExtension(body, COOKIE_EXTENSION, data);
    }

    /// {@return a copy of the body with one bit of the random changed}
    ///
    /// @param body the body
    static byte[] withOtherRandom(byte[] body) {
        var copy = body.clone();
        copy[RANDOM_OFFSET + 31] ^= 1;
        return copy;
    }

    /// {@return the data of an extension, or `null` when the body has none of `type`}
    ///
    /// @param body the body
    /// @param type the extension type
    static byte[] extension(byte[] body, int type) {
        var layout = Layout.of(body);
        if (layout.extensions() >= body.length) {
            return null;
        }
        var end = layout.extensions() + 2 + u16(body, layout.extensions());
        for (var offset = layout.extensions() + 2; offset < end; ) {
            var current = u16(body, offset);
            var length = u16(body, offset + 2);
            if (current == type) {
                var data = new byte[length];
                System.arraycopy(body, offset + 4, data, 0, length);
                return data;
            }
            offset += 4 + length;
        }
        return null;
    }

    /// {@return a copy of the body whose extension of `type` carries `data`, in the same place}
    ///
    /// @param body the body, which must carry the extension
    /// @param type the extension type
    /// @param data the new data
    static byte[] withExtension(byte[] body, int type, byte[] data) {
        var layout = Layout.of(body);
        var start = layout.extensions();
        var end = start + 2 + u16(body, start);
        var extensions = new ByteArrayOutputStream();
        var found = false;
        for (var offset = start + 2; offset < end; ) {
            var current = u16(body, offset);
            var length = u16(body, offset + 2);
            extensions.write(current >>> 8);
            extensions.write(current);
            if (current == type) {
                extensions.write(data.length >>> 8);
                extensions.write(data.length);
                extensions.writeBytes(data);
                found = true;
            } else {
                extensions.write(body, offset + 2, 2 + length);
            }
            offset += 4 + length;
        }
        if (!found) {
            throw new IllegalArgumentException("the hello carries no extension " + type);
        }
        var out = new ByteArrayOutputStream();
        out.write(body, 0, start);
        out.write(extensions.size() >>> 8);
        out.write(extensions.size());
        out.writeBytes(extensions.toByteArray());
        out.write(body, end, body.length - end);
        return out.toByteArray();
    }

    /// {@return the cookie a `HelloVerifyRequest` body carries: `server_version(2) cookie<0..2^8-1>` (RFC 6347
    /// section 4.2.1)}
    ///
    /// @param body the body
    static byte[] helloVerifyCookie(byte[] body) {
        var cookie = new byte[body[2] & 0xFF];
        System.arraycopy(body, 3, cookie, 0, cookie.length);
        return cookie;
    }

    /// {@return the cookie the `cookie` extension of a `HelloRetryRequest` body carries (RFC 8446 section 4.1.4),
    /// or `null`}
    ///
    /// `legacy_version(2) random(32) legacy_session_id_echo<0..32> cipher_suite(2) legacy_compression_method(1)
    /// extensions<6..2^16-1>`
    ///
    /// @param body the body
    static byte[] helloRetryCookie(byte[] body) {
        var offset = 2 + 32;
        offset += 1 + (body[offset] & 0xFF);
        offset += 3;
        var end = offset + 2 + u16(body, offset);
        for (offset += 2; offset < end; ) {
            var type = u16(body, offset);
            var length = u16(body, offset + 2);
            if (type == COOKIE_EXTENSION) {
                var cookie = new byte[u16(body, offset + 4)];
                System.arraycopy(body, offset + 6, cookie, 0, cookie.length);
                return cookie;
            }
            offset += 4 + length;
        }
        return null;
    }

    /// {@return the unsigned 16-bit big-endian value at `offset`}
    private static int u16(byte[] bytes, int offset) {
        return ((bytes[offset] & 0xFF) << 8) | (bytes[offset + 1] & 0xFF);
    }
}
