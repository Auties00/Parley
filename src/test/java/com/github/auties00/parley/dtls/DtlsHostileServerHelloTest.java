package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the client's refusal of a server that answers in the wrong message or names a group the client never
/// configured: a server of this library completes the handshake, while the path rewrites its epoch-0 messages, so
/// each case reaches the client exactly as a hostile server would send it. The rewritten messages are unprotected, so
/// the client refuses them as forgeries and the handshake fails at its timeout, naming the refused alert.
@DisplayName("A DTLS client against a hostile server's hello flight")
class DtlsHostileServerHelloTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final int TYPE = 0xFE02;
    private static final byte[] OFFER = "client data".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HELLO_RETRY_RANDOM =
            HexFormat.of().parseHex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");
    private static final int EXT_KEY_SHARE = 51;
    private static final List<DtlsNamedGroup> CLIENT_GROUPS = List.of(DtlsNamedGroup.X25519, DtlsNamedGroup.SECP256R1);

    /// Rewrites the body of one complete handshake message, or returns `null` to leave it as it is.
    @FunctionalInterface
    private interface MessageRewriter {
        byte[] rewrite(int type, byte[] body);
    }

    /// {@return the failure of a client that offers `extension` against a server whose epoch-0 handshake messages
    /// `rewriter` rewrites on the path}
    ///
    /// @param rewritten counts the datagrams rewritten
    private static DtlsException handshakeThrough(DtlsVersion version, boolean cookies, DtlsExtension extension,
                                                  MessageRewriter rewriter, AtomicInteger rewritten) throws Exception {
        try (var link = new MemoryLink()) {
            link.right.dropFilter = datagram -> {
                var modified = rewriteDatagram(datagram, rewriter);
                if (modified == null) {
                    return false;
                }
                rewritten.incrementAndGet();
                link.right.inject(modified);
                return true;
            };
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(version))
                    .withCookieExchange(cookies).withInitialRetransmit(Duration.ofMillis(100))
                    .withExtensions(List.of(new DtlsExtensionTest.Recording(TYPE, null, OFFER))));
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofMillis(1500));
                } catch (Exception ignored) {
                }
            });
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(version))
                    .withNamedGroups(CLIENT_GROUPS).withInitialRetransmit(Duration.ofMillis(100))
                    .withExtensions(List.of(extension)));
            try {
                return assertThrows(DtlsException.class,
                        () -> client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofMillis(1500)));
            } finally {
                client.close();
                server.close();
                serverThread.join(10_000);
            }
        }
    }

    @Test
    @DisplayName("refuses the answer to its own extension in a DTLS 1.3 ServerHello, never passing it to the extension")
    void customAnswerInServerHello13() throws Exception {
        var extension = new DtlsExtensionTest.Recording(TYPE, OFFER, null);
        var rewritten = new AtomicInteger();
        var failure = handshakeThrough(DtlsVersion.DTLS_1_3, false, extension,
                (type, body) -> type == 2 && !isHelloRetryRequest(body) ? withExtension(body, TYPE, OFFER) : null,
                rewritten);
        assertTrue(rewritten.get() > 0, "no ServerHello was rewritten");
        assertEquals(Optional.of(DtlsAlert.ILLEGAL_PARAMETER), failure.alert(), failure.getMessage());
        assertEquals(0, extension.decodes.get(), "the extension saw an answer from the cleartext ServerHello");
    }

    @Test
    @DisplayName("refuses the answer to its own extension in a HelloRetryRequest")
    void customAnswerInHelloRetryRequest() throws Exception {
        var extension = new DtlsExtensionTest.Recording(TYPE, OFFER, null);
        var rewritten = new AtomicInteger();
        var failure = handshakeThrough(DtlsVersion.DTLS_1_3, true, extension,
                (type, body) -> type == 2 && isHelloRetryRequest(body) ? withExtension(body, TYPE, OFFER) : null,
                rewritten);
        assertTrue(rewritten.get() > 0, "no HelloRetryRequest was rewritten");
        assertEquals(Optional.of(DtlsAlert.ILLEGAL_PARAMETER), failure.alert(), failure.getMessage());
        assertEquals(0, extension.decodes.get());
    }

    @Test
    @DisplayName("refuses a HelloRetryRequest that asks for a known group outside its configuration")
    void helloRetryRequestForUnconfiguredGroup() throws Exception {
        var rewritten = new AtomicInteger();
        var group = new byte[]{0, (byte) DtlsNamedGroup.SECP384R1.id()};
        var failure = handshakeThrough(DtlsVersion.DTLS_1_3, true, new DtlsExtensionTest.Recording(TYPE, null, null),
                (type, body) -> type == 2 && isHelloRetryRequest(body) && !hasExtension(body, EXT_KEY_SHARE)
                        ? withExtension(body, EXT_KEY_SHARE, group) : null,
                rewritten);
        assertTrue(rewritten.get() > 0, "no HelloRetryRequest was rewritten");
        assertEquals(Optional.of(DtlsAlert.ILLEGAL_PARAMETER), failure.alert(), failure.getMessage());
    }

    @Test
    @DisplayName("refuses a DTLS 1.2 ServerKeyExchange on a known curve outside its configuration")
    void serverKeyExchangeOnUnconfiguredCurve() throws Exception {
        var rewritten = new AtomicInteger();
        var failure = handshakeThrough(DtlsVersion.DTLS_1_2, false, new DtlsExtensionTest.Recording(TYPE, null, null),
                (type, body) -> {
                    if (type != 12 || body.length < 3 || body[0] != 3) {
                        return null;
                    }
                    var forged = body.clone();
                    forged[1] = 0;
                    forged[2] = (byte) DtlsNamedGroup.SECP384R1.id();
                    return forged;
                },
                rewritten);
        assertTrue(rewritten.get() > 0, "no ServerKeyExchange was rewritten");
        assertEquals(Optional.of(DtlsAlert.ILLEGAL_PARAMETER), failure.alert(), failure.getMessage());
    }

    /// {@return whether a ServerHello body carries the random of a HelloRetryRequest}
    private static boolean isHelloRetryRequest(byte[] body) {
        return body.length >= 34 && Arrays.equals(body, 2, 34, HELLO_RETRY_RANDOM, 0, 32);
    }

    /// {@return the offset of the extensions length of a ServerHello body}
    private static int extensionsAt(byte[] body) {
        // legacy_version(2) random(32) legacy_session_id_echo(1+n) cipher_suite(2) legacy_compression_method(1)
        return 2 + 32 + 1 + (body[34] & 0xFF) + 3;
    }

    /// {@return whether a ServerHello body carries an extension of `type`}
    private static boolean hasExtension(byte[] body, int type) {
        var reader = ByteBuffer.wrap(body);
        var at = extensionsAt(body);
        var end = at + 2 + reader.getShort(at);
        for (at += 2; at < end; at += 4 + (reader.getShort(at + 2) & 0xFFFF)) {
            if ((reader.getShort(at) & 0xFFFF) == type) {
                return true;
            }
        }
        return false;
    }

    /// {@return a ServerHello body with an extension of `type` and `data` appended to its extensions}
    private static byte[] withExtension(byte[] body, int type, byte[] data) {
        var at = extensionsAt(body);
        var extensionsLength = ByteBuffer.wrap(body).getShort(at) & 0xFFFF;
        var added = 4 + data.length;
        var result = ByteBuffer.allocate(body.length + added).put(body).putShort((short) type)
                .putShort((short) data.length).put(data);
        result.putShort(at, (short) (extensionsLength + added));
        return result.array();
    }

    /// {@return `datagram` with every complete epoch-0 handshake message `rewriter` changes rewritten, or `null` when
    /// it changes none}
    ///
    /// Records of the DTLS 1.3 unified header, which follow the epoch-0 records of a flight, are copied as they are.
    private static byte[] rewriteDatagram(byte[] datagram, MessageRewriter rewriter) {
        var out = new ByteArrayOutputStream();
        var changed = false;
        var at = 0;
        while (at < datagram.length) {
            if ((datagram[at] & 0xE0) == 0x20 || at + 13 > datagram.length) {
                out.write(datagram, at, datagram.length - at);
                break;
            }
            var recordLength = (datagram[at + 11] & 0xFF) << 8 | (datagram[at + 12] & 0xFF);
            var epoch = (datagram[at + 3] & 0xFF) << 8 | (datagram[at + 4] & 0xFF);
            var end = Math.min(datagram.length, at + 13 + recordLength);
            if (datagram[at] != 22 || epoch != 0) {
                out.write(datagram, at, end - at);
                at = end;
                continue;
            }
            var fragment = new ByteArrayOutputStream();
            var recordChanged = false;
            var message = at + 13;
            while (message + 12 <= end) {
                var type = datagram[message] & 0xFF;
                var length = u24(datagram, message + 1);
                var fragmentOffset = u24(datagram, message + 6);
                var fragmentLength = u24(datagram, message + 9);
                var messageEnd = Math.min(end, message + 12 + fragmentLength);
                byte[] rewritten = null;
                if (fragmentOffset == 0 && fragmentLength == length && messageEnd == message + 12 + length) {
                    rewritten = rewriter.rewrite(type, Arrays.copyOfRange(datagram, message + 12, messageEnd));
                }
                if (rewritten == null) {
                    fragment.write(datagram, message, messageEnd - message);
                } else {
                    recordChanged = true;
                    fragment.write(type);
                    writeU24(fragment, rewritten.length);
                    fragment.write(datagram, message + 4, 2);
                    writeU24(fragment, 0);
                    writeU24(fragment, rewritten.length);
                    fragment.writeBytes(rewritten);
                }
                message = messageEnd;
            }
            if (!recordChanged) {
                out.write(datagram, at, end - at);
            } else {
                changed = true;
                var bytes = fragment.toByteArray();
                out.write(datagram, at, 11);
                out.write(bytes.length >>> 8);
                out.write(bytes.length);
                out.writeBytes(bytes);
            }
            at = end;
        }
        return changed ? out.toByteArray() : null;
    }

    private static int u24(byte[] bytes, int at) {
        return (bytes[at] & 0xFF) << 16 | (bytes[at + 1] & 0xFF) << 8 | (bytes[at + 2] & 0xFF);
    }

    private static void writeU24(ByteArrayOutputStream out, int value) {
        out.write(value >>> 16);
        out.write(value >>> 8);
        out.write(value);
    }
}
