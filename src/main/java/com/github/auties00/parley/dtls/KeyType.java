package com.github.auties00.parley.dtls;

import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.util.List;

/// The kinds of certificate key a handshake signs with, which decide the DTLS 1.2 cipher suite and the signature
/// schemes that apply.
enum KeyType {
    /// An elliptic curve key, signing with ECDSA.
    EC,

    /// An RSA key, signing with PKCS #1 v1.5 or PSS.
    RSA,

    /// An Ed25519 key; accepted from peers, never generated.
    ED25519;

    /// The smallest RSA modulus accepted, in bits: NIST SP 800-131A has disallowed smaller keys for signatures since
    /// 2013, and a factorable key would let anyone who factors it impersonate an endpoint that reuses its certificate.
    static final int MIN_RSA_BITS = 2048;

    /// The largest RSA modulus accepted, in bits, which bounds the cost of verifying a peer's signature.
    static final int MAX_RSA_BITS = 8192;

    /// The curves an EC key may be on: P-256, P-384 and P-521, the ones the signature schemes name.
    private static final List<ECParameterSpec> CURVES = List.of(curve("secp256r1"), curve("secp384r1"),
            curve("secp521r1"));

    /// {@return the kind of a public key}
    ///
    /// @param key the key
    /// @throws IllegalArgumentException if the key is of another kind
    static KeyType of(PublicKey key) {
        if (key instanceof ECKey) {
            return EC;
        }
        if (key instanceof RSAKey) {
            return RSA;
        }
        if (key.getAlgorithm().equalsIgnoreCase("Ed25519") || key.getAlgorithm().equalsIgnoreCase("EdDSA")) {
            return ED25519;
        }
        throw new IllegalArgumentException("unsupported key algorithm " + key.getAlgorithm());
    }

    /// {@return the kind of a public key strong enough to authenticate an endpoint}
    ///
    /// An RSA key needs a modulus of [#MIN_RSA_BITS] to [#MAX_RSA_BITS] bits, an EC key one of the named curves
    /// P-256, P-384 and P-521.
    ///
    /// @param key the key
    /// @throws IllegalArgumentException if the key is of another kind, or too weak or too large
    static KeyType ofAcceptable(PublicKey key) {
        var type = of(key);
        switch (key) {
            case RSAKey rsa -> {
                var bits = rsa.getModulus().bitLength();
                if (bits < MIN_RSA_BITS) {
                    throw new WeakKeyException("RSA key of " + bits + " bits, below " + MIN_RSA_BITS);
                }
                if (bits > MAX_RSA_BITS) {
                    throw new IllegalArgumentException("RSA key of " + bits + " bits, above " + MAX_RSA_BITS);
                }
            }
            case ECKey ec -> {
                if (!isNamedCurve(ec.getParams())) {
                    throw new IllegalArgumentException("EC key on a curve other than P-256, P-384 and P-521");
                }
            }
            default -> {
            }
        }
        return type;
    }

    /// {@return whether EC domain parameters are those of P-256, P-384 or P-521}
    private static boolean isNamedCurve(ECParameterSpec params) {
        for (var curve : CURVES) {
            if (curve.getCurve().equals(params.getCurve()) && curve.getGenerator().equals(params.getGenerator())
                    && curve.getOrder().equals(params.getOrder()) && curve.getCofactor() == params.getCofactor()) {
                return true;
            }
        }
        return false;
    }

    /// {@return the domain parameters of a named curve}
    private static ECParameterSpec curve(String name) {
        try {
            var parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec(name));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    /// The failure of a key that is supported but too weak to authenticate an endpoint.
    static final class WeakKeyException extends IllegalArgumentException {
        /// Creates the failure.
        ///
        /// @param message the reason
        WeakKeyException(String message) {
            super(message);
        }
    }
}
