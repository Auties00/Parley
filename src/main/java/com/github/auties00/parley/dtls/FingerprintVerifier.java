package com.github.auties00.parley.dtls;

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.List;

/// The verifier of [DtlsCertificateVerifier#fingerprints(List)]: the leaf must match one of the signalled
/// fingerprints.
///
/// The handshake recognizes it and matches the encoded leaf before decoding it, as it always has, so a certificate
/// that matches no fingerprint is refused with `bad_certificate` however it decodes; [#verify(List)] serves a caller
/// that holds a decoded chain.
///
/// @param accepted the fingerprints the leaf may match, those of the strongest hash function signalled
record FingerprintVerifier(List<DtlsFingerprint> accepted) implements DtlsCertificateVerifier {
    @Override
    public void verify(List<X509Certificate> chain) throws DtlsException {
        try {
            check(chain.getFirst().getEncoded());
        } catch (CertificateEncodingException exception) {
            throw new DtlsException(DtlsAlert.BAD_CERTIFICATE, false, "the peer's certificate cannot be encoded",
                    exception);
        }
    }

    /// Checks the DER encoding of a leaf against every accepted fingerprint, all of them, whatever matches first.
    ///
    /// @param leaf the DER encoding of the peer's leaf certificate
    /// @throws DtlsException with `bad_certificate` if no fingerprint matches
    void check(byte[] leaf) throws DtlsException {
        var matches = false;
        for (var fingerprint : accepted) {
            matches |= fingerprint.matches(leaf);
        }
        if (!matches) {
            throw new DtlsException(DtlsAlert.BAD_CERTIFICATE, "the peer's certificate matches no signalled fingerprint");
        }
    }
}
