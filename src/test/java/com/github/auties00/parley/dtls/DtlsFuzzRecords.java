package com.github.auties00.parley.dtls;

import java.util.Arrays;

/// The record layers of the DTLS record fuzz target: a reader holding fixed read keys, and a writer holding the same
/// keys for its seeds.
///
/// DTLS 1.2 has the plaintext epoch 0 and epoch 1 under AES-128-GCM with a key of sixteen `0x11` bytes and an
/// implicit nonce of four zero bytes; DTLS 1.3 has epochs 2 and 3 under `TLS_AES_128_GCM_SHA256` keys derived from
/// the traffic secrets of 32 `0x22` and 32 `0x33` bytes.
final class DtlsFuzzRecords {
    private DtlsFuzzRecords() {
        throw new AssertionError("DtlsFuzzRecords cannot be instantiated");
    }

    /// {@return a reader of one version holding the read keys}
    static RecordLayer reader(boolean dtls13) {
        var layer = new RecordLayer();
        if (dtls13) {
            layer.setVersion(DtlsVersion.DTLS_1_3);
            layer.installRead(2, Dtls13RecordCipher.fromSecret(DtlsCipherSuite.TLS_AES_128_GCM_SHA256, secret(0x22)));
            layer.installRead(3, Dtls13RecordCipher.fromSecret(DtlsCipherSuite.TLS_AES_128_GCM_SHA256, secret(0x33)));
        } else {
            layer.setVersion(DtlsVersion.DTLS_1_2);
            layer.installRead(1, new Dtls12RecordCipher(Aead.AES_128_GCM, key(), new byte[4]));
        }
        return layer;
    }

    /// {@return a writer of one version holding the same keys as write keys}
    static RecordLayer writer(boolean dtls13) {
        var layer = new RecordLayer();
        if (dtls13) {
            layer.setVersion(DtlsVersion.DTLS_1_3);
            layer.installWrite(2, Dtls13RecordCipher.fromSecret(DtlsCipherSuite.TLS_AES_128_GCM_SHA256, secret(0x22)));
            layer.installWrite(3, Dtls13RecordCipher.fromSecret(DtlsCipherSuite.TLS_AES_128_GCM_SHA256, secret(0x33)));
        } else {
            layer.setVersion(DtlsVersion.DTLS_1_2);
            layer.installWrite(1, new Dtls12RecordCipher(Aead.AES_128_GCM, key(), new byte[4]));
        }
        return layer;
    }

    private static byte[] key() {
        var key = new byte[16];
        Arrays.fill(key, (byte) 0x11);
        return key;
    }

    private static byte[] secret(int value) {
        var secret = new byte[32];
        Arrays.fill(secret, (byte) value);
        return secret;
    }
}
