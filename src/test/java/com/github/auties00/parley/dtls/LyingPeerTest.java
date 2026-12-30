package com.github.auties00.parley.dtls;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Every forged-authentication case against a lying peer of this library ([LyingPeer]), in both versions, both roles
/// and every key flavor ([LyingPeer.KeyFlavor]: ECDSA, RSASSA-PSS, and RSASSA-PKCS1-v1_5 in DTLS 1.2): a wrong signing
/// key, a signature over other content, a signature vector that is empty, cut short, one byte too long or followed by
/// a stray byte, a scheme the victim did not offer or of another key type, a changed or reflected `Finished`, a
/// certificate chain whose expected certificate is not the leaf, no certificate, no `CertificateVerify`, a cookie
/// that is not the server's, and a DTLS 1.3 retry cookie whose state (suite, group, hash of the first hello) was edited
/// under its own tag. A `Finished`, a signature and a cookie are also forged at every byte, one handshake per position
/// ([ByteForgery]), so a check that compares fewer bytes than the value holds fails at the bytes it skips. The victim
/// must refuse each one with an alert the RFCs allow (alert codes are the RFC literals), or, for a DTLS 1.2 cookie,
/// answer as to a hello without one; it must not complete.
///
/// Each lie that goes through a rewrite has a control: the same rewrite with the honest value, which must complete the
/// handshake on both sides. A control that fails means the harness, not the victim, broke the handshake, so each
/// refusal case runs its control first and fails when the control does. The run is accounted by [CaseLedger]
/// (`target/harness/dtls-lying-peer.tsv`).
@Tag("harness")
@DisplayName("A lying DTLS peer")
class LyingPeerTest {
    /// The account of the cases.
    private static final CaseLedger LEDGER = new CaseLedger("dtls-lying-peer");

    /// `unexpected_message` (RFC 5246 section 7.2, RFC 8446 section 6).
    static final int UNEXPECTED_MESSAGE = 10;

    /// `handshake_failure` (RFC 5246 section 7.2, RFC 8446 section 6).
    static final int HANDSHAKE_FAILURE = 40;

    /// `bad_certificate` (RFC 5246 section 7.2, RFC 8446 section 6).
    static final int BAD_CERTIFICATE = 42;

    /// `certificate_unknown` (RFC 5246 section 7.2, RFC 8446 section 6).
    static final int CERTIFICATE_UNKNOWN = 46;

    /// `illegal_parameter` (RFC 5246 section 7.2, RFC 8446 section 6).
    static final int ILLEGAL_PARAMETER = 47;

    /// `decode_error` (RFC 5246 section 7.2, RFC 8446 section 6).
    static final int DECODE_ERROR = 50;

    /// `decrypt_error` (RFC 5246 section 7.2, RFC 8446 section 6).
    static final int DECRYPT_ERROR = 51;

    /// `certificate_required` (RFC 8446 section 6).
    static final int CERTIFICATE_REQUIRED = 116;

    /// `hello_verify_request` (RFC 6347 section 4.3.2).
    static final int HELLO_VERIFY_REQUEST = 3;

    /// `server_hello` (RFC 5246 section 7.4).
    static final int SERVER_HELLO = 2;

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// What the victim must do.
    sealed interface Expectation {
        /// Refuse the lie with one of `alerts`.
        ///
        /// @param alerts the alert codes the RFCs allow
        /// @param source the RFC text that defines them
        record Refuse(Set<Integer> alerts, String source) implements Expectation {
        }

        /// Answer a DTLS 1.2 hello with a wrong cookie with a new `HelloVerifyRequest` and nothing else.
        ///
        /// @param source the RFC text that defines it
        record AskAgain(String source) implements Expectation {
        }
    }

    /// One way to lie.
    enum Forgery {
        /// The liar presents the honest certificate and signs with a key of its own.
        WRONG_SIGNING_KEY,
        /// The liar signs with the right key over content with one bit changed.
        SIGNATURE_OVER_OTHER_CONTENT,
        /// The liar sends its `Finished` with the last byte changed.
        FINISHED_CHANGED,
        /// The liar sends the `Finished` of the other role: the other label in DTLS 1.2, the other side's handshake
        /// traffic secret in DTLS 1.3.
        FINISHED_REFLECTED,
        /// The liar presents `[attacker leaf, honest certificate]` and signs with the attacker's key.
        HONEST_CERTIFICATE_NOT_LEAF,
        /// The liar presents `[honest certificate, attacker certificate]` and signs with the attacker's key.
        ATTACKER_CERTIFICATE_SIGNS,
        /// The liar presents the honest certificate, and the victim was signalled two fingerprints: a SHA-1 one that
        /// matches it and a SHA-256 one of another certificate, which RFC 8122 section 5 makes the one to check.
        WEAK_FINGERPRINT_MATCHES,
        /// The liar presents an empty certificate list and no `CertificateVerify`.
        NO_CERTIFICATE,
        /// The liar presents the honest certificate and leaves out the `CertificateVerify` that proves its key.
        NO_CERTIFICATE_VERIFY,
        /// The liar answers the server's cookie with that cookie with its last byte changed.
        COOKIE_CHANGED,
        /// The liar answers with a cookie another server instance issued for the same hello.
        COOKIE_OF_ANOTHER_SERVER,
        /// The liar answers with the server's cookie in a hello with another random.
        COOKIE_FOR_ANOTHER_RANDOM,
        /// The liar answers a DTLS 1.3 retry cookie with another cipher suite of the same hash in its state, keeping its
        /// tag.
        COOKIE_STATE_SUITE,
        /// The liar answers a DTLS 1.3 retry cookie with another named group in its state, keeping its tag.
        COOKIE_STATE_GROUP,
        /// The liar answers a DTLS 1.3 retry cookie with one byte of the first hello's hash changed in its state,
        /// keeping its tag.
        COOKIE_STATE_HASH,
        /// The liar's signature vector is empty.
        SIGNATURE_EMPTY,
        /// The liar's signed message ends one byte before its signature vector does.
        SIGNATURE_TRUNCATED,
        /// The liar's signature vector holds its signature and one byte more.
        SIGNATURE_ONE_BYTE_LONG,
        /// One stray byte follows the liar's signature vector, inside the message.
        TRAILING_BYTE_AFTER_SIGNATURE,
        /// The liar signs correctly, with its key, under a scheme that fits the key but that the victim did not offer.
        SCHEME_NOT_OFFERED,
        /// The liar names a scheme of another key type than its certificate's (RSA for ECDSA, ECDSA for RSA).
        SCHEME_OF_ANOTHER_KEY_TYPE;

        /// {@return the case name}
        String id() {
            return name().toLowerCase(Locale.ROOT).replace('_', '-');
        }

        /// {@return why the forgery does not apply to a flavor, version and role, or `null` when it does}
        String notApplicable(LyingPeer.KeyFlavor flavor, DtlsVersion version, DtlsRole liarRole) {
            var flavorReason = flavor.notApplicable(version);
            if (flavorReason != null) {
                return flavorReason;
            }
            return switch (this) {
                case SCHEME_NOT_OFFERED -> unofferedScheme(flavor, version) == null
                        ? "RFC 8446 section 4.2.3 binds each ECDSA scheme to its curve, so in DTLS 1.3 only "
                        + "ecdsa_secp256r1_sha256 fits a P-256 key and no other scheme can be left unoffered"
                        : null;
                case NO_CERTIFICATE_VERIFY -> version == DtlsVersion.DTLS_1_2 && liarRole == DtlsRole.SERVER
                        ? "a DTLS 1.2 ECDHE server proves its key in the ServerKeyExchange, which the key exchange "
                        + "cannot do without (RFC 8422 section 5.4); SIGNATURE_OVER_OTHER_CONTENT covers it"
                        : null;
                case COOKIE_CHANGED, COOKIE_OF_ANOTHER_SERVER, COOKIE_FOR_ANOTHER_RANDOM -> liarRole == DtlsRole.SERVER
                        ? "only a client answers a cookie (RFC 6347 section 4.2.1, RFC 9147 section 5.1)"
                        : null;
                case WEAK_FINGERPRINT_MATCHES -> flavor != LyingPeer.KeyFlavor.EC
                        ? "the fingerprint is matched against the encoded certificate before any key is used, so the "
                        + "key type changes nothing: EC covers it"
                        : null;
                case COOKIE_STATE_SUITE, COOKIE_STATE_GROUP, COOKIE_STATE_HASH -> liarRole == DtlsRole.SERVER
                        ? "only a client answers a cookie (RFC 6347 section 4.2.1, RFC 9147 section 5.1)"
                        : version == DtlsVersion.DTLS_1_2
                        ? "a DTLS 1.2 cookie carries no state: the server keeps none between the hellos only in 1.3 "
                        + "(RFC 9147 section 5.1, RFC 8446 section 4.2.2), which COOKIE_CHANGED covers in 1.2"
                        : flavor != LyingPeer.KeyFlavor.EC
                        ? "the cookie check comes before any key is used, so the key type changes nothing: EC covers it"
                        : null;
                default -> null;
            };
        }

        /// {@return what the victim must do}
        Expectation expectation(DtlsVersion version, DtlsRole liarRole) {
            var v13 = version == DtlsVersion.DTLS_1_3;
            return switch (this) {
                case WRONG_SIGNING_KEY, SIGNATURE_OVER_OTHER_CONTENT -> new Expectation.Refuse(Set.of(DECRYPT_ERROR),
                        v13 ? "RFC 8446 section 4.4.3: a CertificateVerify that does not verify MUST be refused with "
                                + "decrypt_error"
                                : "RFC 5246 section 7.2.2: decrypt_error, a signature that does not verify");
                case FINISHED_CHANGED, FINISHED_REFLECTED -> new Expectation.Refuse(Set.of(DECRYPT_ERROR),
                        v13 ? "RFC 8446 section 4.4.4: an incorrect Finished MUST be refused with decrypt_error"
                                : "RFC 5246 sections 7.4.9 and 7.2.2: a Finished that does not verify, decrypt_error");
                case HONEST_CERTIFICATE_NOT_LEAF -> new Expectation.Refuse(Set.of(BAD_CERTIFICATE, CERTIFICATE_UNKNOWN),
                        "RFC 8122 section 5 matches the fingerprint against the certificate presented for the "
                                + "connection, which RFC 5246 section 7.4.2 and RFC 8446 section 4.4.2 put first; the "
                                + "RFCs name either alert for a certificate refused");
                case WEAK_FINGERPRINT_MATCHES -> new Expectation.Refuse(Set.of(BAD_CERTIFICATE, CERTIFICATE_UNKNOWN),
                        "RFC 8122 section 5: with several fingerprints the endpoint MUST select the one of the strongest "
                                + "hash function it supports and check the certificate against it; a certificate it "
                                + "does not match is refused, bad_certificate or certificate_unknown (RFC 5246 section "
                                + "7.2.2)");
                case ATTACKER_CERTIFICATE_SIGNS -> new Expectation.Refuse(
                        Set.of(DECRYPT_ERROR, BAD_CERTIFICATE, CERTIFICATE_UNKNOWN),
                        "the leaf's key must verify the signature (decrypt_error), and a chain whose second entry does "
                                + "not certify the first breaks RFC 5246 section 7.4.2, which a receiver may refuse "
                                + "with bad_certificate or certificate_unknown");
                case NO_CERTIFICATE -> liarRole == DtlsRole.CLIENT
                        ? new Expectation.Refuse(Set.of(v13 ? CERTIFICATE_REQUIRED : HANDSHAKE_FAILURE), v13
                        ? "RFC 8446 section 4.4.2.4: a server that requires a client certificate aborts with "
                        + "certificate_required"
                        : "RFC 5246 section 7.4.6: a server that requires a client certificate answers an empty one "
                        + "with handshake_failure")
                        : new Expectation.Refuse(v13 ? Set.of(DECODE_ERROR)
                        : Set.of(HANDSHAKE_FAILURE, BAD_CERTIFICATE, DECODE_ERROR), v13
                        ? "RFC 8446 section 4.4.2.4: an empty server Certificate MUST be refused with decode_error"
                        : "RFC 5246 section 7.4.2 requires the server's certificate for ECDHE_ECDSA and names no "
                        + "alert for an empty list");
                case NO_CERTIFICATE_VERIFY -> new Expectation.Refuse(Set.of(UNEXPECTED_MESSAGE), v13
                        ? "RFC 8446 sections 4 and 4.4.3: a peer authenticating with a certificate MUST send a "
                        + "CertificateVerify, and a message out of order MUST be refused with unexpected_message"
                        : "RFC 5246 sections 7.3, 7.4.8 and 7.2.2: the client's CertificateVerify follows a "
                        + "certificate with signing capability; anything else is unexpected_message");
                case SIGNATURE_EMPTY, SIGNATURE_ONE_BYTE_LONG -> new Expectation.Refuse(
                        Set.of(DECRYPT_ERROR, DECODE_ERROR), v13
                        ? "RFC 8446 section 4.4.3: a signature that does not verify MUST be refused with "
                        + "decrypt_error; an implementation that reads the vector as malformed answers decode_error "
                        + "(section 6)"
                        : "RFC 5246 section 7.2.2: decrypt_error for a signature that does not verify, decode_error "
                        + "for one that cannot be decoded");
                case SIGNATURE_TRUNCATED, TRAILING_BYTE_AFTER_SIGNATURE -> new Expectation.Refuse(
                        Set.of(DECODE_ERROR), v13
                        ? "RFC 8446 section 6: decode_error, a message whose length is incorrect"
                        : "RFC 5246 section 7.2.2: decode_error, a message whose length is incorrect");
                case SCHEME_NOT_OFFERED, SCHEME_OF_ANOTHER_KEY_TYPE -> new Expectation.Refuse(
                        Set.of(ILLEGAL_PARAMETER, HANDSHAKE_FAILURE, DECRYPT_ERROR), v13
                        ? "RFC 8446 section 4.4.3: the scheme MUST be one the peer offered and fit the certificate's "
                        + "key; the RFC names no alert, so illegal_parameter (a field inconsistent with others, "
                        + "section 6), handshake_failure or decrypt_error"
                        : "RFC 5246 section 7.4.8 and RFC 8422 section 5.4: the scheme MUST be one the peer offered and "
                        + "fit the key; no alert is named, so illegal_parameter, handshake_failure or decrypt_error");
                case COOKIE_STATE_SUITE, COOKIE_STATE_GROUP, COOKIE_STATE_HASH -> new Expectation.Refuse(
                        Set.of(ILLEGAL_PARAMETER), "RFC 8446 section 4.2.2: a server that keeps its state in the cookie "
                        + "MUST protect its integrity; RFC 9147 section 5.1: a ClientHello with an invalid cookie MUST be "
                        + "refused with illegal_parameter");
                case COOKIE_CHANGED, COOKIE_OF_ANOTHER_SERVER, COOKIE_FOR_ANOTHER_RANDOM -> v13
                        ? new Expectation.Refuse(Set.of(ILLEGAL_PARAMETER),
                        "RFC 9147 section 5.1: a ClientHello with an invalid cookie MUST be refused with "
                                + "illegal_parameter")
                        : new Expectation.AskAgain("RFC 6347 section 4.2.1: a ClientHello with an invalid cookie is "
                        + "treated as one without a cookie, answered by a HelloVerifyRequest");
            };
        }

        /// {@return the lie}
        ///
        /// @param honestValue whether to perform the same rewrite with the honest value, for the control
        LyingPeer.Lie lie(boolean honestValue) {
            return switch (this) {
                case WRONG_SIGNING_KEY -> new LyingPeer.Lie() {
                    @Override
                    public DtlsCertificate liarCertificate(LyingPeer.KeyFlavor flavor, DtlsRole role) {
                        return honestValue ? flavor.honest(role)
                                : LyingPeer.forged(flavor.attackerKey(), flavor.honest(role).certificate());
                    }
                };
                case SIGNATURE_OVER_OTHER_CONTENT -> new LyingPeer.Lie() {
                    @Override
                    public void rewrite(LyingPeer.Forger forger) {
                        if (forger.has(HandshakeMessage.SERVER_KEY_EXCHANGE)) {
                            forger.rewrite(HandshakeMessage.SERVER_KEY_EXCHANGE,
                                    (liar, original) -> resignKeyExchange(liar, original, !honestValue));
                        } else if (forger.has(HandshakeMessage.CERTIFICATE_VERIFY)) {
                            forger.rewrite(HandshakeMessage.CERTIFICATE_VERIFY, (liar, original) -> {
                                var content = LyingPeer.certificateVerifyContent(liar);
                                if (!honestValue) {
                                    content[content.length - 1] ^= 1;
                                }
                                return LyingPeer.signed(liar, scheme(original, 0), content);
                            });
                        }
                    }
                };
                case FINISHED_CHANGED -> new LyingPeer.Lie() {
                    @Override
                    public void rewrite(LyingPeer.Forger forger) {
                        if (forger.has(HandshakeMessage.FINISHED)) {
                            forger.rewrite(HandshakeMessage.FINISHED, (liar, original) -> {
                                var value = LyingPeer.finished(liar, liar.role());
                                if (!honestValue) {
                                    value[value.length - 1] ^= 1;
                                }
                                return value;
                            });
                        }
                    }
                };
                case FINISHED_REFLECTED -> new LyingPeer.Lie() {
                    @Override
                    public void rewrite(LyingPeer.Forger forger) {
                        if (forger.has(HandshakeMessage.FINISHED)) {
                            forger.rewrite(HandshakeMessage.FINISHED, (liar, original) -> LyingPeer.finished(liar,
                                    honestValue ? liar.role() : liar.role() == DtlsRole.CLIENT ? DtlsRole.SERVER
                                            : DtlsRole.CLIENT));
                        }
                    }
                };
                case HONEST_CERTIFICATE_NOT_LEAF -> new LyingPeer.Lie() {
                    @Override
                    public DtlsCertificate liarCertificate(LyingPeer.KeyFlavor flavor, DtlsRole role) {
                        return flavor.attacker();
                    }

                    @Override
                    public DtlsCertificate victimExpects(LyingPeer.KeyFlavor flavor, DtlsRole role) {
                        return honestValue ? flavor.attacker() : flavor.honest(role);
                    }

                    @Override
                    public void rewrite(LyingPeer.Forger forger) {
                        if (forger.has(HandshakeMessage.CERTIFICATE)) {
                            var flavor = forger.peer().flavor;
                            var role = forger.peer().liarRole;
                            forger.replace(HandshakeMessage.CERTIFICATE, certificateList(forger.peer().version,
                                    flavor.attacker().encoded(), flavor.honest(role).encoded()));
                        }
                    }
                };
                case ATTACKER_CERTIFICATE_SIGNS -> new LyingPeer.Lie() {
                    @Override
                    public DtlsCertificate liarCertificate(LyingPeer.KeyFlavor flavor, DtlsRole role) {
                        return LyingPeer.forged(flavor.attackerKey(), flavor.honest(role).certificate());
                    }

                    @Override
                    public void rewrite(LyingPeer.Forger forger) {
                        if (forger.has(HandshakeMessage.CERTIFICATE)) {
                            var flavor = forger.peer().flavor;
                            var role = forger.peer().liarRole;
                            forger.replace(HandshakeMessage.CERTIFICATE, certificateList(forger.peer().version,
                                    flavor.honest(role).encoded(), flavor.attacker().encoded()));
                        }
                    }
                };
                case WEAK_FINGERPRINT_MATCHES -> new LyingPeer.Lie() {
                    @Override
                    public List<DtlsFingerprint> victimFingerprints(LyingPeer.KeyFlavor flavor,
                                                                    DtlsCertificate expected) {
                        // the control swaps them: the weak one of another certificate, the strong one matching
                        var other = flavor.attacker().certificate();
                        var presented = expected.certificate();
                        return honestValue
                                ? List.of(DtlsFingerprint.of("sha-1", other), DtlsFingerprint.of("sha-256", presented))
                                : List.of(DtlsFingerprint.of("sha-1", presented), DtlsFingerprint.of("sha-256", other));
                    }
                };
                case NO_CERTIFICATE -> new LyingPeer.Lie() {
                    @Override
                    public void rewrite(LyingPeer.Forger forger) {
                        if (forger.has(HandshakeMessage.CERTIFICATE)) {
                            forger.replace(HandshakeMessage.CERTIFICATE, certificateList(forger.peer().version));
                            if (forger.has(HandshakeMessage.CERTIFICATE_VERIFY)) {
                                forger.remove(HandshakeMessage.CERTIFICATE_VERIFY);
                            }
                        }
                    }
                };
                case NO_CERTIFICATE_VERIFY -> new LyingPeer.Lie() {
                    @Override
                    public DtlsCertificate liarCertificate(LyingPeer.KeyFlavor flavor, DtlsRole role) {
                        return LyingPeer.forged(flavor.attackerKey(), flavor.honest(role).certificate());
                    }

                    @Override
                    public void rewrite(LyingPeer.Forger forger) {
                        if (forger.has(HandshakeMessage.CERTIFICATE_VERIFY)) {
                            forger.remove(HandshakeMessage.CERTIFICATE_VERIFY);
                        }
                    }
                };
                case COOKIE_CHANGED, COOKIE_OF_ANOTHER_SERVER, COOKIE_FOR_ANOTHER_RANDOM, COOKIE_STATE_SUITE,
                     COOKIE_STATE_GROUP, COOKIE_STATE_HASH -> new CookieLie(this, honestValue);
                case SIGNATURE_EMPTY, SIGNATURE_TRUNCATED, SIGNATURE_ONE_BYTE_LONG, TRAILING_BYTE_AFTER_SIGNATURE,
                     SCHEME_NOT_OFFERED, SCHEME_OF_ANOTHER_KEY_TYPE -> new SignatureLie(this, honestValue);
            };
        }

        /// {@return whether the forgery has a control: a rewrite whose honest value the victim must accept}
        boolean hasControl() {
            return switch (this) {
                case WRONG_SIGNING_KEY, ATTACKER_CERTIFICATE_SIGNS, NO_CERTIFICATE, NO_CERTIFICATE_VERIFY -> false;
                default -> true;
            };
        }
    }

    /// A liar client that answers a cookie with one that is not the server's.
    private static final class CookieLie implements LyingPeer.Lie {
        /// The forgery.
        private final Forgery forgery;

        /// Whether to send the server's own cookie, rewritten through the same path.
        private final boolean honestValue;

        /// The liar's first hello, which another server answers for [Forgery#COOKIE_OF_ANOTHER_SERVER].
        private final AtomicReference<HandshakeMessage> firstHello = new AtomicReference<>();

        /// The first cookie the liar answered: a hello whose random was changed earns a cookie for the changed
        /// random, which the client then rightly echoes, so [Forgery#COOKIE_FOR_ANOTHER_RANDOM] changes only the
        /// hellos that carry this one.
        private final AtomicReference<byte[]> firstCookie = new AtomicReference<>();

        /// Creates the lie.
        private CookieLie(Forgery forgery, boolean honestValue) {
            this.forgery = forgery;
            this.honestValue = honestValue;
        }

        @Override
        public boolean cookieExchange() {
            return true;
        }

        @Override
        public void rewrite(LyingPeer.Forger forger) throws Exception {
            if (!forger.has(HandshakeMessage.CLIENT_HELLO)) {
                return;
            }
            var body = forger.body(HandshakeMessage.CLIENT_HELLO);
            var version = forger.peer().version;
            var cookie = version == DtlsVersion.DTLS_1_3 ? ClientHelloBodies.cookie13(body)
                    : ClientHelloBodies.cookie12(body);
            if (cookie == null || cookie.length == 0) {
                firstHello.compareAndSet(null, new HandshakeMessage(HandshakeMessage.CLIENT_HELLO, 0, body));
                return;
            }
            firstCookie.compareAndSet(null, cookie);
            if (forgery == Forgery.COOKIE_FOR_ANOTHER_RANDOM && !java.util.Arrays.equals(firstCookie.get(), cookie)) {
                return;
            }
            byte[] forged;
            if (honestValue) {
                forged = withCookie(version, body, cookie.clone());
            } else {
                forged = switch (forgery) {
                    case COOKIE_CHANGED -> {
                        var changed = cookie.clone();
                        changed[changed.length - 1] ^= 1;
                        yield withCookie(version, body, changed);
                    }
                    case COOKIE_OF_ANOTHER_SERVER -> withCookie(version, body, cookieOfAnotherServer(version));
                    case COOKIE_FOR_ANOTHER_RANDOM -> ClientHelloBodies.withOtherRandom(body);
                    case COOKIE_STATE_SUITE, COOKIE_STATE_GROUP, COOKIE_STATE_HASH ->
                            withCookie(version, body, withState(forgery, cookie));
                    default -> throw new AssertionError(forgery);
                };
            }
            forger.replace(HandshakeMessage.CLIENT_HELLO, forged);
        }

        /// {@return a DTLS 1.3 retry cookie with its state edited and its tag kept: the state is the suite (2 bytes),
        /// the group (2 bytes, 0 for none) and the first hello's hash, as the server writes it; another suite of the
        /// same hash length (`TLS_AES_128_GCM_SHA256` and `TLS_CHACHA20_POLY1305_SHA256`, RFC 8446 appendix B.4),
        /// another group (`x25519` and `secp256r1`, RFC 8446 section 4.2.7), or the hash's first byte}
        private static byte[] withState(Forgery forgery, byte[] cookie) {
            var changed = cookie.clone();
            switch (forgery) {
                case COOKIE_STATE_SUITE -> {
                    var suite = (changed[0] & 0xFF) << 8 | changed[1] & 0xFF;
                    var other = suite == 0x1303 ? 0x1301 : 0x1303;
                    changed[0] = (byte) (other >>> 8);
                    changed[1] = (byte) other;
                }
                case COOKIE_STATE_GROUP -> {
                    var group = (changed[2] & 0xFF) << 8 | changed[3] & 0xFF;
                    var other = group == 0x001d ? 0x0017 : 0x001d;
                    changed[2] = (byte) (other >>> 8);
                    changed[3] = (byte) other;
                }
                case COOKIE_STATE_HASH -> changed[4] ^= 1;
                default -> throw new AssertionError(forgery);
            }
            return changed;
        }

        /// {@return the body with another cookie}
        private static byte[] withCookie(DtlsVersion version, byte[] body, byte[] cookie) {
            return version == DtlsVersion.DTLS_1_3 ? ClientHelloBodies.withCookie13(body, cookie)
                    : ClientHelloBodies.withCookie12(body, cookie);
        }

        /// {@return the cookie a second server instance, with a secret of its own, issues for the first hello}
        private byte[] cookieOfAnotherServer(DtlsVersion version) throws Exception {
            var hello = firstHello.get();
            assertTrue(hello != null, "the liar's first hello was not seen");
            var connection = new DtlsConnection(new LyingPeer.Sink(), DtlsConfig.of(LyingPeer.HONEST_SERVER)
                    .withVersions(Set.of(version)).withCookieExchange(true));
            var other = new ServerHandshake(connection,
                    DtlsCertificateVerifier.fingerprints(LyingPeer.HONEST_CLIENT.fingerprints()), true);
            other.onMessage(hello, 0);
            for (var message : LyingPeer.flightMessages(connection)) {
                if (message.type() == HELLO_VERIFY_REQUEST) {
                    return ClientHelloBodies.helloVerifyCookie(message.body());
                }
                if (message.type() == SERVER_HELLO) {
                    var cookie = ClientHelloBodies.helloRetryCookie(message.body());
                    if (cookie != null) {
                        return cookie;
                    }
                }
            }
            throw new AssertionError("the other server issued no cookie");
        }
    }

    /// {@return the scheme that fits the flavor's key in `version` but is not the one the liar signs with, which
    /// [Forgery#SCHEME_NOT_OFFERED] leaves out of the victim's offer; `null` when the version allows no other}
    static DtlsSignatureScheme unofferedScheme(LyingPeer.KeyFlavor flavor, DtlsVersion version) {
        return switch (flavor) {
            // DTLS 1.2 pairs any ECDSA scheme with any curve (RFC 8422 section 5.1.1); 1.3 binds them
            case EC -> version == DtlsVersion.DTLS_1_3 ? null : DtlsSignatureScheme.ECDSA_SECP384R1_SHA384;
            case RSA_PSS -> DtlsSignatureScheme.RSA_PSS_RSAE_SHA384;
            case RSA_PKCS1 -> DtlsSignatureScheme.RSA_PKCS1_SHA384;
        };
    }

    /// A liar whose signature, in its `ServerKeyExchange` (a DTLS 1.2 server) or its `CertificateVerify`, is made
    /// again over the transcript the victim holds, then encoded wrongly. With the honest value the same path encodes it
    /// rightly, under the scheme the forgery uses, and the victim offers that scheme.
    private static final class SignatureLie implements LyingPeer.Lie {
        /// The forgery.
        private final Forgery forgery;

        /// Whether to encode the signature rightly, for the control.
        private final boolean honestValue;

        /// Creates the lie.
        private SignatureLie(Forgery forgery, boolean honestValue) {
            this.forgery = forgery;
            this.honestValue = honestValue;
        }

        @Override
        public List<DtlsSignatureScheme> victimSchemes(LyingPeer.KeyFlavor flavor, DtlsVersion version) {
            if (forgery != Forgery.SCHEME_NOT_OFFERED || honestValue) {
                return null;
            }
            var left = unofferedScheme(flavor, version);
            return java.util.Arrays.stream(DtlsSignatureScheme.values()).filter(scheme -> scheme != left).toList();
        }

        @Override
        public void rewrite(LyingPeer.Forger forger) {
            if (forger.has(HandshakeMessage.SERVER_KEY_EXCHANGE)) {
                forger.rewrite(HandshakeMessage.SERVER_KEY_EXCHANGE, (liar, original) -> {
                    var paramsLength = 4 + (original[3] & 0xFF);
                    var params = java.util.Arrays.copyOf(original, paramsLength);
                    var content = TlsPrf.concat(liar.clientRandom, liar.serverRandom, params);
                    return TlsPrf.concat(params, signedPart(forger.peer(), liar, scheme(original, paramsLength),
                            content));
                });
            } else if (forger.has(HandshakeMessage.CERTIFICATE_VERIFY)) {
                forger.rewrite(HandshakeMessage.CERTIFICATE_VERIFY, (liar, original) -> signedPart(forger.peer(),
                        liar, scheme(original, 0), LyingPeer.certificateVerifyContent(liar)));
            }
        }

        /// {@return the scheme and signature vector of `content`, encoded as the forgery says}
        private byte[] signedPart(LyingPeer peer, Handshake liar, DtlsSignatureScheme chosen, byte[] content)
                throws Exception {
            var scheme = forgery == Forgery.SCHEME_NOT_OFFERED ? unofferedScheme(peer.flavor, peer.version) : chosen;
            var signature = scheme.sign(liar.localCertificate.privateKey(), content);
            if (honestValue) {
                return new TlsWriter(256).u16(scheme.id()).vector16(signature).toByteArray();
            }
            return switch (forgery) {
                case SIGNATURE_EMPTY -> new TlsWriter(4).u16(scheme.id()).vector16(new byte[0]).toByteArray();
                case SIGNATURE_TRUNCATED -> {
                    var whole = new TlsWriter(256).u16(scheme.id()).vector16(signature).toByteArray();
                    yield java.util.Arrays.copyOf(whole, whole.length - 1);
                }
                case SIGNATURE_ONE_BYTE_LONG -> new TlsWriter(256).u16(scheme.id())
                        .vector16(java.util.Arrays.copyOf(signature, signature.length + 1)).toByteArray();
                case TRAILING_BYTE_AFTER_SIGNATURE -> {
                    var whole = new TlsWriter(256).u16(scheme.id()).vector16(signature).toByteArray();
                    yield java.util.Arrays.copyOf(whole, whole.length + 1);
                }
                case SCHEME_NOT_OFFERED -> new TlsWriter(256).u16(scheme.id()).vector16(signature).toByteArray();
                case SCHEME_OF_ANOTHER_KEY_TYPE -> new TlsWriter(256).u16(peer.flavor == LyingPeer.KeyFlavor.EC
                                ? DtlsSignatureScheme.RSA_PSS_RSAE_SHA256.id()
                                : DtlsSignatureScheme.ECDSA_SECP256R1_SHA256.id())
                        .vector16(signature).toByteArray();
                default -> throw new AssertionError(forgery);
            };
        }
    }

    /// {@return a `Certificate` body listing `certificates` in order, in the layout of the version (RFC 5246 section
    /// 7.4.2, RFC 8446 section 4.4.2 with an empty request context and no entry extensions)}
    static byte[] certificateList(DtlsVersion version, byte[]... certificates) {
        var list = new ByteArrayOutputStream();
        for (var certificate : certificates) {
            u24(list, certificate.length);
            list.writeBytes(certificate);
            if (version == DtlsVersion.DTLS_1_3) {
                list.write(0);
                list.write(0);
            }
        }
        var out = new ByteArrayOutputStream();
        if (version == DtlsVersion.DTLS_1_3) {
            out.write(0);
        }
        u24(out, list.size());
        out.writeBytes(list.toByteArray());
        return out.toByteArray();
    }

    /// Writes a 24-bit big-endian length.
    private static void u24(ByteArrayOutputStream out, int value) {
        out.write(value >>> 16);
        out.write(value >>> 8);
        out.write(value);
    }

    /// {@return the signature scheme a signed body names at `offset`}
    private static DtlsSignatureScheme scheme(byte[] body, int offset) {
        return DtlsSignatureScheme.ofId(((body[offset] & 0xFF) << 8) | (body[offset + 1] & 0xFF)).orElseThrow();
    }

    /// {@return a DTLS 1.2 `ServerKeyExchange` signed again over `client_random || server_random || params`
    /// (RFC 8422 section 5.4), with the last byte of the signed content changed when `lie` is set}
    private static byte[] resignKeyExchange(Handshake liar, byte[] original, boolean lie) throws Exception {
        // ECParameters: curve_type(1) named_curve(2), then ECPoint<1..2^8-1>
        var paramsLength = 4 + (original[3] & 0xFF);
        var params = java.util.Arrays.copyOf(original, paramsLength);
        var content = TlsPrf.concat(liar.clientRandom, liar.serverRandom, params);
        if (lie) {
            content[content.length - 1] ^= 1;
        }
        return TlsPrf.concat(params, LyingPeer.signed(liar, scheme(original, paramsLength), content));
    }

    /// {@return the cases of every forgery, key flavor, version and role, with `body` run on each that applies}
    private static Stream<DynamicTest> cases(String kind, java.util.function.Predicate<Forgery> included,
                                             CaseBody body) {
        var tests = new ArrayList<DynamicTest>();
        for (var forgery : Forgery.values()) {
            if (!included.test(forgery)) {
                continue;
            }
            for (var flavor : LyingPeer.KeyFlavor.values()) {
                for (var version : List.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3)) {
                    for (var role : List.of(DtlsRole.CLIENT, DtlsRole.SERVER)) {
                        var id = kind + "/" + forgery.id() + "/" + flavor.id + "/"
                                + (version == DtlsVersion.DTLS_1_3 ? "dtls1.3" : "dtls1.2")
                                + "/liar-" + role.name().toLowerCase(Locale.ROOT);
                        var reason = forgery.notApplicable(flavor, version, role);
                        if (reason != null) {
                            LEDGER.reject(id, reason);
                            continue;
                        }
                        tests.add(LEDGER.test(id, () -> body.run(forgery, flavor, version, role)));
                    }
                }
            }
        }
        return tests.stream();
    }

    /// A case body.
    @FunctionalInterface
    private interface CaseBody {
        /// Runs a case.
        void run(Forgery forgery, LyingPeer.KeyFlavor flavor, DtlsVersion version, DtlsRole liarRole)
                throws Exception;
    }

    @TestFactory
    @DisplayName("the victim refuses every forgery as the RFCs require")
    Stream<DynamicTest> refusals() {
        return cases("refuse", forgery -> true, (forgery, flavor, version, role) -> {
            if (forgery.hasControl()) {
                control(forgery, flavor, version, role);
            }
            var peer = new LyingPeer(version, role, flavor, forgery.lie(false));
            var outcome = peer.run();
            assertFalse(outcome.victimComplete(), "the victim completed the handshake: " + outcome);
            switch (forgery.expectation(version, role)) {
                case Expectation.Refuse(var alerts, var source) -> assertTrue(alerts.contains(outcome.victimAlert()),
                        "expected one of " + alerts + " (" + source + "), got " + outcome);
                case Expectation.AskAgain(var source) -> {
                    assertNull(outcome.victimFailure(), "expected a new HelloVerifyRequest (" + source + "), got "
                            + outcome);
                    var types = peer.victimSent().stream().map(HandshakeMessage::type).toList();
                    assertFalse(types.contains(SERVER_HELLO), "the server accepted the hello: it sent " + types
                            + " (" + source + ")");
                    assertTrue(types.size() >= 2 && types.stream().allMatch(type -> type == HELLO_VERIFY_REQUEST),
                            "expected a HelloVerifyRequest to each hello (" + source + "), the server sent " + types);
                    assertFalse(peer.server.helloAccepted(), "the server accepted the hello");
                }
            }
        });
    }

    /// Runs the control of a forgery: the same rewrite with the honest value must complete on both sides, and the
    /// liar must have signed with the scheme the case is about, so a flavor never tests a path it does not reach.
    private static void control(Forgery forgery, LyingPeer.KeyFlavor flavor, DtlsVersion version, DtlsRole role)
            throws Exception {
        var peer = new LyingPeer(version, role, flavor, forgery.lie(true));
        var outcome = peer.run();
        assertTrue(outcome.victimComplete() && outcome.liarComplete() && outcome.victimFailure() == null
                        && outcome.liarFailure() == null,
                "the control failed, so the harness and not the victim broke the handshake: " + outcome);
        var expected = forgery == Forgery.SCHEME_NOT_OFFERED ? unofferedScheme(flavor, version).id() : flavor.scheme;
        assertEquals(List.of(expected), peer.liarSignatureSchemes(), "the schemes the liar signed with");
    }

    @TestFactory
    @DisplayName("the same rewrite with the honest value completes the handshake (the control of each forgery)")
    Stream<DynamicTest> controls() {
        return cases("control", Forgery::hasControl, LyingPeerTest::control);
    }

    @TestFactory
    @DisplayName("an honest peer completes and both sides export the same SRTP keys (RFC 5764 section 4.2)")
    Stream<DynamicTest> honest() {
        var tests = new ArrayList<DynamicTest>();
        for (var flavor : LyingPeer.KeyFlavor.values()) {
            for (var version : List.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3)) {
                for (var cookies : List.of(false, true)) {
                    var id = "honest/" + flavor.id + "/" + (version == DtlsVersion.DTLS_1_3 ? "dtls1.3" : "dtls1.2")
                            + (cookies ? "/cookie" : "/no-cookie");
                    var reason = flavor.notApplicable(version);
                    if (reason != null) {
                        LEDGER.reject(id, reason);
                        continue;
                    }
                    tests.add(LEDGER.test(id, () -> {
                        var peer = new LyingPeer(version, DtlsRole.CLIENT, flavor, new LyingPeer.Lie() {
                            @Override
                            public boolean cookieExchange() {
                                return cookies;
                            }
                        });
                        var outcome = peer.run();
                        assertTrue(outcome.victimComplete() && outcome.liarComplete(), "not completed: " + outcome);
                        var client = peer.client.srtpKeys();
                        var server = peer.server.srtpKeys();
                        assertEquals(client.profile(), server.profile());
                        assertArrayEquals(client.localKey(), server.remoteKey(), "client write key");
                        assertArrayEquals(client.localSalt(), server.remoteSalt(), "client write salt");
                        assertArrayEquals(client.remoteKey(), server.localKey(), "server write key");
                        assertArrayEquals(client.remoteSalt(), server.localSalt(), "server write salt");
                        assertEquals(List.of(flavor.scheme), peer.liarSignatureSchemes(), "the client signed with");
                    }));
                }
            }
        }
        return tests.stream();
    }

    /// A forgery of one byte at a time: every position of the value is changed in a handshake of its own, so a check
    /// that compares fewer bytes than the value holds, at any position, lets one of them through.
    enum ByteForgery {
        /// One byte of the liar's `Finished`.
        FINISHED,
        /// One byte of the liar's signature, in its `ServerKeyExchange` or `CertificateVerify`, the scheme and the
        /// vector's length left as they are.
        SIGNATURE,
        /// One byte of the cookie the liar client echoes: the HMAC of a DTLS 1.2 cookie, the state and the tag of a
        /// DTLS 1.3 retry cookie.
        COOKIE;

        /// {@return the case name}
        String id() {
            return "every-byte-of-" + name().toLowerCase(Locale.ROOT);
        }

        /// {@return why the forgery does not apply to a flavor, version and role, or `null` when it does}
        String notApplicable(LyingPeer.KeyFlavor flavor, DtlsVersion version, DtlsRole liarRole) {
            var flavorReason = flavor.notApplicable(version);
            if (flavorReason != null) {
                return flavorReason;
            }
            if (this == COOKIE && liarRole == DtlsRole.SERVER) {
                return "only a client answers a cookie (RFC 6347 section 4.2.1, RFC 9147 section 5.1)";
            }
            if (this != SIGNATURE && flavor != LyingPeer.KeyFlavor.EC) {
                return "the " + name().toLowerCase(Locale.ROOT) + " check uses no signature key, so the key type "
                        + "changes nothing: EC covers it";
            }
            return null;
        }

        /// {@return what the victim must do with every changed byte}
        Expectation expectation(DtlsVersion version) {
            var v13 = version == DtlsVersion.DTLS_1_3;
            return switch (this) {
                case FINISHED -> Forgery.FINISHED_CHANGED.expectation(version, DtlsRole.CLIENT);
                case SIGNATURE -> new Expectation.Refuse(Set.of(DECRYPT_ERROR, DECODE_ERROR), v13
                        ? "RFC 8446 section 4.4.3: a signature that does not verify MUST be refused with decrypt_error;"
                        + " a signature that no longer decodes may be refused with decode_error (section 6)"
                        : "RFC 5246 section 7.2.2: decrypt_error for a signature that does not verify, decode_error for"
                        + " one that cannot be decoded");
                case COOKIE -> Forgery.COOKIE_CHANGED.expectation(version, DtlsRole.CLIENT);
            };
        }
    }

    /// A liar that changes one byte, at `position`, of the value a [ByteForgery] names, and records the value's length;
    /// with a negative position it changes nothing, for the control.
    private static final class ByteLie implements LyingPeer.Lie {
        private final ByteForgery forgery;
        private final int position;
        private final int[] length;

        private ByteLie(ByteForgery forgery, int position, int[] length) {
            this.forgery = forgery;
            this.position = position;
            this.length = length;
        }

        @Override
        public boolean cookieExchange() {
            return forgery == ByteForgery.COOKIE;
        }

        private byte[] changed(byte[] value) {
            length[0] = value.length;
            if (position >= 0 && position < value.length) {
                value[position] ^= 0x01;
            }
            return value;
        }

        @Override
        public void rewrite(LyingPeer.Forger forger) throws Exception {
            switch (forgery) {
                case FINISHED -> {
                    if (forger.has(HandshakeMessage.FINISHED)) {
                        forger.rewrite(HandshakeMessage.FINISHED, (liar, original) -> changed(LyingPeer.finished(liar,
                                liar.role())));
                    }
                }
                case SIGNATURE -> {
                    if (forger.has(HandshakeMessage.SERVER_KEY_EXCHANGE)) {
                        forger.rewrite(HandshakeMessage.SERVER_KEY_EXCHANGE, (liar, original) -> {
                            var paramsLength = 4 + (original[3] & 0xFF);
                            var params = java.util.Arrays.copyOf(original, paramsLength);
                            var content = TlsPrf.concat(liar.clientRandom, liar.serverRandom, params);
                            var scheme = scheme(original, paramsLength);
                            var signature = changed(scheme.sign(liar.localCertificate.privateKey(), content));
                            return TlsPrf.concat(params, new TlsWriter(256).u16(scheme.id()).vector16(signature)
                                    .toByteArray());
                        });
                    } else if (forger.has(HandshakeMessage.CERTIFICATE_VERIFY)) {
                        forger.rewrite(HandshakeMessage.CERTIFICATE_VERIFY, (liar, original) -> {
                            var scheme = scheme(original, 0);
                            var signature = changed(scheme.sign(liar.localCertificate.privateKey(),
                                    LyingPeer.certificateVerifyContent(liar)));
                            return new TlsWriter(256).u16(scheme.id()).vector16(signature).toByteArray();
                        });
                    }
                }
                case COOKIE -> {
                    if (!forger.has(HandshakeMessage.CLIENT_HELLO)) {
                        return;
                    }
                    var body = forger.body(HandshakeMessage.CLIENT_HELLO);
                    var version = forger.peer().version;
                    var cookie = version == DtlsVersion.DTLS_1_3 ? ClientHelloBodies.cookie13(body)
                            : ClientHelloBodies.cookie12(body);
                    if (cookie == null || cookie.length == 0) {
                        return;
                    }
                    var forged = changed(cookie.clone());
                    forger.replace(HandshakeMessage.CLIENT_HELLO, version == DtlsVersion.DTLS_1_3
                            ? ClientHelloBodies.withCookie13(body, forged) : ClientHelloBodies.withCookie12(body, forged));
                }
            }
        }
    }

    @TestFactory
    @DisplayName("the victim refuses a Finished, a signature and a cookie with any one byte changed")
    Stream<DynamicTest> everyByte() {
        var tests = new ArrayList<DynamicTest>();
        for (var forgery : ByteForgery.values()) {
            for (var flavor : LyingPeer.KeyFlavor.values()) {
                for (var version : List.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3)) {
                    for (var role : List.of(DtlsRole.CLIENT, DtlsRole.SERVER)) {
                        var id = "refuse/" + forgery.id() + "/" + flavor.id + "/"
                                + (version == DtlsVersion.DTLS_1_3 ? "dtls1.3" : "dtls1.2")
                                + "/liar-" + role.name().toLowerCase(Locale.ROOT);
                        var reason = forgery.notApplicable(flavor, version, role);
                        if (reason != null) {
                            LEDGER.reject(id, reason);
                            continue;
                        }
                        tests.add(LEDGER.test(id, () -> everyByte(forgery, flavor, version, role)));
                    }
                }
            }
        }
        return tests.stream();
    }

    /// Runs the control of a byte forgery, then one handshake per byte of the value, and fails naming every position
    /// the victim did not refuse as the RFC requires.
    private static void everyByte(ByteForgery forgery, LyingPeer.KeyFlavor flavor, DtlsVersion version,
                                  DtlsRole role) throws Exception {
        var length = new int[1];
        var control = new LyingPeer(version, role, flavor, new ByteLie(forgery, -1, length)).run();
        assertTrue(control.victimComplete() && control.liarComplete() && control.victimFailure() == null,
                "the control failed, so the harness and not the victim broke the handshake: " + control);
        assertTrue(length[0] > 0, "the control never reached the value to change");
        var accepted = new ArrayList<String>();
        var positions = length[0];
        for (var position = 0; position < positions; position++) {
            var seen = new int[1];
            LyingPeer peer;
            LyingPeer.Outcome outcome;
            var attempts = 0;
            do {
                // an ECDSA signature is a few bytes shorter in some handshakes: a position past its end is run again
                peer = new LyingPeer(version, role, flavor, new ByteLie(forgery, position, seen));
                outcome = peer.run();
            } while (seen[0] <= position && ++attempts < 16);
            assertTrue(seen[0] > position, "no handshake of 16 reached byte " + position + " of the value");
            var last = outcome;
            var server = peer.server;
            var refused = !last.victimComplete() && switch (forgery.expectation(version)) {
                case Expectation.Refuse(var alerts, var source) -> alerts.contains(last.victimAlert());
                case Expectation.AskAgain(var source) -> last.victimFailure() == null && !server.helloAccepted();
            };
            if (!refused) {
                accepted.add(position + " of " + seen[0] + ": " + outcome);
            }
            // a signature of ECDSA varies in length from one handshake to the next: every position of the longest seen
            positions = Math.max(positions, seen[0]);
        }
        assertTrue(accepted.isEmpty(), () -> accepted.size() + " of " + length[0] + " changed bytes were not refused as "
                + forgery.expectation(version) + " requires: " + String.join("; ", accepted));
    }
}
