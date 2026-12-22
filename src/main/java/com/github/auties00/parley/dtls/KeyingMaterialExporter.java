package com.github.auties00.parley.dtls;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/// The keying material exporter of one completed association, holding only the secrets the configured labels need,
/// until it is wiped.
///
/// The DTLS 1.2 exporter is the PRF over the master secret (RFC 5705):
///
/// ```text
/// PRF(master_secret, label, client_random || server_random [|| uint16(context length) || context])
/// ```
///
/// so it keeps the master secret itself. The DTLS 1.3 exporter (RFC 8446 section 7.5) expands, for each label, the
/// secret `Derive-Secret(exporter_master_secret, label, "")`:
///
/// ```text
/// HKDF-Expand-Label(Derive-Secret(exporter_master_secret, label, ""), "exporter", Hash(context), length)
/// ```
///
/// so it keeps one derived secret per configured label and wipes the exporter master secret: a label not configured
/// can no longer be exported from what remains. Every secret is wiped by [#wipe()], which the transport calls when
/// the association closes or fails.
///
/// @spec https://www.rfc-editor.org/rfc/rfc5705.html RFC 5705: Keying Material Exporters for Transport Layer Security (TLS)
/// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
final class KeyingMaterialExporter {
    /// The longest context RFC 5705 allows, the bound of its 16-bit length.
    static final int MAX_CONTEXT_LENGTH = 0xFFFF;

    /// The PRF labels of DTLS 1.2 itself, which RFC 5705 section 4 forbids an exporter label to collide with.
    static final Set<String> RESERVED_LABELS = Set.of("client finished", "server finished", "master secret",
            "key expansion", "extended master secret");

    /// The longest label: the DTLS 1.3 `HkdfLabel` carries `dtls13` and the label in a vector of at most 255 bytes.
    static final int MAX_LABEL_LENGTH = 255 - Hkdf.DTLS13.length();

    /// The hash of the negotiated suite.
    private final HashAlgorithm hash;

    /// The DTLS 1.3 label prefix: `dtls13`, or `tls13 ` for the TLS 1.3 vectors of the tests.
    private final String prefix;

    /// The DTLS 1.2 master secret, or `null` in DTLS 1.3 and once wiped; guarded by [#lock].
    private byte[] masterSecret;

    /// `client_random || server_random` in DTLS 1.2, or `null` in DTLS 1.3.
    private final byte[] randoms;

    /// The DTLS 1.3 derived secret of each configured label, or `null` in DTLS 1.2; emptied once wiped; guarded by
    /// [#lock].
    private final Map<String, byte[]> labelSecrets;

    /// The configured labels.
    private final Set<String> labels;

    /// Guards the secrets against a concurrent [#wipe()].
    private final Object lock = new Object();

    /// Whether the secrets were wiped; guarded by [#lock].
    private boolean wiped;

    /// Creates an exporter.
    private KeyingMaterialExporter(HashAlgorithm hash, String prefix, byte[] masterSecret, byte[] randoms,
                                   Map<String, byte[]> labelSecrets, Set<String> labels) {
        this.hash = hash;
        this.prefix = prefix;
        this.masterSecret = masterSecret;
        this.randoms = randoms;
        this.labelSecrets = labelSecrets;
        this.labels = Set.copyOf(labels);
    }

    /// {@return a DTLS 1.2 exporter, holding a copy of the master secret}
    ///
    /// @param hash         the hash of the suite's PRF
    /// @param masterSecret the master secret, copied
    /// @param clientRandom the client random
    /// @param serverRandom the server random
    /// @param labels       the configured labels
    static KeyingMaterialExporter dtls12(HashAlgorithm hash, byte[] masterSecret, byte[] clientRandom,
                                         byte[] serverRandom, Set<String> labels) {
        return new KeyingMaterialExporter(hash, null, masterSecret.clone(), TlsPrf.concat(clientRandom, serverRandom),
                null, labels);
    }

    /// {@return a DTLS 1.3 exporter, holding one derived secret per label}
    ///
    /// @param hash                 the hash of the suite
    /// @param prefix               the `HKDF-Expand-Label` prefix, [Hkdf#DTLS13] outside the tests
    /// @param exporterMasterSecret the exporter master secret, which the exporter does not keep
    /// @param labels               the configured labels
    static KeyingMaterialExporter dtls13(HashAlgorithm hash, String prefix, byte[] exporterMasterSecret,
                                         Set<String> labels) {
        var secrets = new HashMap<String, byte[]>(labels.size() * 2);
        for (var label : labels) {
            secrets.put(label, labelSecret13(hash, prefix, exporterMasterSecret, label));
        }
        return new KeyingMaterialExporter(hash, prefix, null, null, secrets, labels);
    }

    /// {@return `Derive-Secret(exporter_master_secret, label, "")`, the secret one label exports from}
    ///
    /// @param hash                 the hash
    /// @param prefix               the label prefix
    /// @param exporterMasterSecret the exporter master secret
    /// @param label                the label
    static byte[] labelSecret13(HashAlgorithm hash, String prefix, byte[] exporterMasterSecret, String label) {
        return Hkdf.expandLabel(hash, prefix, exporterMasterSecret, label, hash.hash(new byte[0]), hash.length());
    }

    /// {@return the DTLS 1.3 exporter output from a label's derived secret}
    ///
    /// @param hash        the hash
    /// @param prefix      the label prefix
    /// @param labelSecret the label's derived secret
    /// @param context     the context, `null` hashing as empty
    /// @param length      the output length
    static byte[] expand13(HashAlgorithm hash, String prefix, byte[] labelSecret, byte[] context, int length) {
        return Hkdf.expandLabel(hash, prefix, labelSecret, "exporter", hash.hash(context == null ? new byte[0] : context),
                length);
    }

    /// {@return the DTLS 1.2 exporter output}
    ///
    /// @param hash         the hash of the suite's PRF
    /// @param masterSecret the master secret
    /// @param randoms      `client_random || server_random`
    /// @param label        the label
    /// @param context      the context, or `null` for none, which differs from an empty one
    /// @param length       the output length
    static byte[] export12(HashAlgorithm hash, byte[] masterSecret, byte[] randoms, String label, byte[] context,
                           int length) {
        var seed = context == null ? randoms
                : TlsPrf.concat(randoms, new byte[]{(byte) (context.length >>> 8), (byte) context.length}, context);
        return TlsPrf.compute(hash, masterSecret, label, seed, length);
    }

    /// {@return the most bytes one export may produce: 255 times the hash length, the HKDF bound, also applied to
    /// DTLS 1.2 so one limit holds in both versions}
    int maxLength() {
        return 255 * hash.length();
    }

    /// {@return `length` bytes of keying material exported under a configured label}
    ///
    /// @param label   the label, one of the configured ones
    /// @param context the context, or `null` for none
    /// @param length  the number of bytes, 1 to [#maxLength()]
    /// @throws IllegalArgumentException if the label is not configured, the context is longer than
    ///                                  [#MAX_CONTEXT_LENGTH] or the length is out of range
    /// @throws IllegalStateException    if the exporter was wiped
    byte[] export(String label, byte[] context, int length) {
        if (!labels.contains(label)) {
            throw new IllegalArgumentException("exporter label not configured: " + label);
        }
        if (context != null && context.length > MAX_CONTEXT_LENGTH) {
            throw new IllegalArgumentException("exporter context of " + context.length + " bytes, above "
                    + MAX_CONTEXT_LENGTH);
        }
        if (length < 1 || length > maxLength()) {
            throw new IllegalArgumentException("exporter length " + length + " outside 1 to " + maxLength());
        }
        synchronized (lock) {
            if (wiped) {
                throw new IllegalStateException("the association closed and its exporter secrets were wiped");
            }
            if (labelSecrets != null) {
                return expand13(hash, prefix, labelSecrets.get(label), context, length);
            }
            return export12(hash, masterSecret, randoms, label, context, length);
        }
    }

    /// Wipes every secret; later exports throw.
    void wipe() {
        synchronized (lock) {
            if (wiped) {
                return;
            }
            wiped = true;
            if (masterSecret != null) {
                Arrays.fill(masterSecret, (byte) 0);
                masterSecret = null;
            }
            if (labelSecrets != null) {
                for (var secret : labelSecrets.values()) {
                    Arrays.fill(secret, (byte) 0);
                }
                labelSecrets.clear();
            }
        }
    }

    /// Fails unless a label can be configured: printable ASCII, 1 to [#MAX_LABEL_LENGTH] characters, and not one of
    /// the [reserved][#RESERVED_LABELS] PRF labels.
    ///
    /// @param label the label
    /// @throws IllegalArgumentException if it cannot
    static void checkLabel(String label) {
        if (label.isEmpty() || label.length() > MAX_LABEL_LENGTH) {
            throw new IllegalArgumentException("exporter label of " + label.length() + " characters, not 1 to "
                    + MAX_LABEL_LENGTH);
        }
        for (var index = 0; index < label.length(); index++) {
            var character = label.charAt(index);
            if (character < 0x20 || character > 0x7E) {
                throw new IllegalArgumentException("exporter label is not printable ASCII");
            }
        }
        if (RESERVED_LABELS.contains(label)) {
            throw new IllegalArgumentException("exporter label collides with a DTLS 1.2 PRF label: " + label);
        }
    }
}
