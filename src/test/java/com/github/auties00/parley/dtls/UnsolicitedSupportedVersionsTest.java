package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// A DTLS 1.2-only client never sends `supported_versions`, so a ServerHello carrying it holds an extension the
/// client did not request: the client MUST abort with `unsupported_extension` (RFC 5246 section 7.4.1.4), as it does
/// for every other unsolicited ServerHello extension, not with `illegal_parameter`.
@DisplayName("A ServerHello with supported_versions sent to a DTLS 1.2-only client")
class UnsolicitedSupportedVersionsTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("is refused with unsupported_extension (RFC 5246 section 7.4.1.4)")
    void refused() throws Exception {
        var driver = new HandshakeDriver(CLIENT, SERVER, Set.of(DtlsVersion.DTLS_1_2));
        DtlsException failure = null;
        for (var item : HandshakeDriver.flight(driver.serverConnection)) {
            var message = item.message();
            if (message.type() == HandshakeMessage.SERVER_HELLO) {
                var body = message.body();
                // legacy_version(2) random(32) session_id(1+n) cipher_suite(2) compression(1) extensions(2+m)
                var at = 2 + 32;
                at += 1 + (body[at] & 0xFF);
                at += 3;
                var extensionsLength = (body[at] & 0xFF) << 8 | (body[at + 1] & 0xFF);
                // supported_versions selecting DTLS 1.2 (0xFEFD)
                var extra = new byte[]{0, 43, 0, 2, (byte) 0xFE, (byte) 0xFD};
                var rewritten = new byte[body.length + extra.length];
                System.arraycopy(body, 0, rewritten, 0, body.length);
                System.arraycopy(extra, 0, rewritten, body.length, extra.length);
                rewritten[at] = (byte) ((extensionsLength + extra.length) >>> 8);
                rewritten[at + 1] = (byte) (extensionsLength + extra.length);
                var hello = new HandshakeMessage(HandshakeMessage.SERVER_HELLO, message.messageSeq(), rewritten);
                failure = assertThrows(DtlsException.class, () -> driver.client.onMessage(hello, item.epoch()));
                break;
            }
        }
        assertNotNull(failure, "the server sent no ServerHello");
        assertEquals(Optional.of(DtlsAlert.UNSUPPORTED_EXTENSION), failure.alert(), failure.getMessage());
    }
}
