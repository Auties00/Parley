package com.github.auties00.parley.dtls;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.ECKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/// The server side of a DTLS handshake: picks DTLS 1.3 when the client offers it and the configuration allows it,
/// DTLS 1.2 otherwise, and always requests the client's certificate, since WebRTC authenticates both sides.
///
/// With [DtlsConfig#cookieExchange()] the server proves the client's address before committing to the handshake:
/// with a `HelloVerifyRequest` in DTLS 1.2, with a `HelloRetryRequest` carrying a cookie in DTLS 1.3. A DTLS 1.3
/// `HelloRetryRequest` also asks for another key share when the client sent none for a group the server supports.
///
/// Until it accepts a hello the server is stateless: it answers each `ClientHello` on its own, whatever its message
/// sequence number, so a hello forged in the client's name never changes how the genuine one is answered.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc8422.html RFC 8422: Elliptic Curve Cryptography (ECC) Cipher Suites for Transport Layer Security (TLS) Versions 1.2 and Earlier
/// @spec https://www.rfc-editor.org/rfc/rfc5746.html RFC 5746: Transport Layer Security (TLS) Renegotiation Indication Extension
final class ServerHandshake extends Handshake {
    /// The scheme codes a DTLS 1.2 server assumes when the client sends no `signature_algorithms`.
    private static final List<Integer> DEFAULT_SCHEMES_12 = List.of(0x0403, 0x0401);

    /// The handshake types of the DTLS 1.3 server's encrypted flight, in the order RFC 8446 section 4 sends them.
    private static final List<Integer> ENCRYPTED_FLIGHT = List.of(HandshakeMessage.ENCRYPTED_EXTENSIONS,
            HandshakeMessage.CERTIFICATE_REQUEST, HandshakeMessage.CERTIFICATE, HandshakeMessage.CERTIFICATE_VERIFY,
            HandshakeMessage.FINISHED);

    /// Test hook: when set, the DTLS 1.3 server sends these messages of its encrypted flight in this order instead of
    /// [#ENCRYPTED_FLIGHT], each also covered by its transcript, so tests can play a server that skips or reorders
    /// messages yet computes a matching `Finished`.
    static volatile List<Integer> encryptedFlightForTesting;

    /// Whether DTLS 1.2 is configured.
    private final boolean support12;

    /// Whether DTLS 1.3 is configured.
    private final boolean support13;

    /// The secret the cookies are derived from.
    private final byte[] cookieSecret = random();

    /// Whether the client's hello was accepted.
    private boolean helloAccepted;

    /// The signature schemes the client accepts.
    private List<Integer> clientSchemes = List.of();

    /// The DTLS 1.2 group.
    private DtlsNamedGroup group;

    /// The DTLS 1.2 ephemeral key pair.
    private java.security.KeyPair ephemeral;

    /// Whether the client's `CertificateVerify` verified.
    private boolean clientVerified;

    /// Creates the server side.
    ///
    /// @param connection         the connection
    /// @param verifier           the verifier of the peer's certificate
    /// @param requireSrtp        whether an SRTP profile must be agreed
    ServerHandshake(DtlsConnection connection, DtlsCertificateVerifier verifier, boolean requireSrtp) {
        super(connection, verifier, requireSrtp);
        this.support12 = ClientHandshake.offers(config, DtlsVersion.DTLS_1_2);
        this.support13 = ClientHandshake.offers(config, DtlsVersion.DTLS_1_3);
    }

    @Override
    boolean helloAccepted() {
        return helloAccepted;
    }

    @Override
    boolean unkeyedFlightsReceived() {
        return helloAccepted && (version == DtlsVersion.DTLS_1_3 || clientVerified);
    }

    @Override
    DtlsRole role() {
        return DtlsRole.SERVER;
    }

    @Override
    void start() {
    }

    @Override
    void onMessage(HandshakeMessage message, long epoch) throws IOException {
        if (complete) {
            return;
        }
        if (!helloAccepted) {
            requireEpoch(epoch, 0, message);
            if (message.type() != HandshakeMessage.CLIENT_HELLO) {
                throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "expected ClientHello, got message " + message.type());
            }
            onClientHello(message);
            return;
        }
        if (version == DtlsVersion.DTLS_1_3) {
            onMessage13(message, epoch);
        } else {
            onMessage12(message, epoch);
        }
    }

    /// Parses a `ClientHello` and continues in the version it leads to.
    private void onClientHello(HandshakeMessage message) throws IOException {
        var reader = new TlsReader(message.body());
        var legacyVersion = reader.u16();
        var random = reader.bytes(32);
        reader.vector8();
        var legacyCookie = reader.vector8();
        var suites = readU16List(reader.sub16());
        var compression = reader.vector8();
        var extensions = readExtensions(reader);
        var compressionNull = false;
        for (var method : compression) {
            compressionNull |= method == 0;
        }
        if (!compressionNull) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the client offers no null compression");
        }
        var offered13 = false;
        // a client sending supported_versions is negotiated from it alone, never from legacy_version
        // (RFC 8446 section 4.2.1)
        var offered12 = legacyVersion <= DtlsVersion.DTLS_1_2.wireValue();
        var supportedVersions = extensions.get(EXT_SUPPORTED_VERSIONS);
        if (supportedVersions != null) {
            var versions = new TlsReader(supportedVersions);
            var list = readU16List(versions.sub8());
            versions.expectEnd();
            offered13 = list.contains(DtlsVersion.DTLS_1_3.wireValue());
            offered12 = list.contains(DtlsVersion.DTLS_1_2.wireValue());
        }
        if (support13 && offered13) {
            // RFC 8446 section 4.1.2: a TLS 1.3 ClientHello offers exactly the null compression method
            if (compression.length != 1) {
                throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the client offers compression methods other than null");
            }
            clientHello13(message, random, legacyCookie, suites, extensions);
        } else if (support12 && offered12) {
            clientHello12(message, random, legacyCookie, suites, extensions);
        } else {
            throw new DtlsException(DtlsAlert.PROTOCOL_VERSION, "no common DTLS version");
        }
    }

    /// Accepts a DTLS 1.2 `ClientHello`, or answers it with a `HelloVerifyRequest`.
    private void clientHello12(HandshakeMessage message, byte[] random, byte[] legacyCookie, List<Integer> suites,
                               Map<Integer, byte[]> extensions) throws IOException {
        var expectedCookie = cookie(random);
        if (config.cookieExchange() && !MessageDigest.isEqual(expectedCookie, legacyCookie)) {
            var body = new TlsWriter(40).u16(0xFEFF).vector8(expectedCookie).toByteArray();
            var request = new HandshakeMessage(HandshakeMessage.HELLO_VERIFY_REQUEST, message.messageSeq(), body);
            connection.sendFlight(List.of(new Outgoing.HelloVerifyRequest(request.dtlsEncoding(),
                    connection.peerHelloSequence())), false);
            return;
        }
        var schemes = extensions.get(EXT_SIGNATURE_ALGORITHMS);
        var acceptedSchemes = schemes == null ? DEFAULT_SCHEMES_12 : readSignatureAlgorithms(schemes);
        DtlsCipherSuite chosen = null;
        DtlsCertificate certificate = null;
        var groupsData = extensions.get(EXT_SUPPORTED_GROUPS);
        List<Integer> offeredGroups = null;
        if (groupsData != null) {
            var groupsReader = new TlsReader(groupsData);
            offeredGroups = readU16List(groupsReader.sub16());
            groupsReader.expectEnd();
        }
        // the certificates are in the configured preference order, so they are tried before the suites
        for (var candidateCertificate : config.certificates()) {
            if (DtlsSignatureScheme.choose(config.signatureSchemes(), candidateCertificate.privateKey(), acceptedSchemes,
                    version).isEmpty()) {
                continue;
            }
            // an ECDSA certificate must be on a curve the client lists (RFC 8422 section 5.1)
            if (offeredGroups != null && candidateCertificate.certificate().getPublicKey() instanceof ECKey ec
                    && !offeredGroups.contains(curveGroup(ec))) {
                continue;
            }
            for (var candidate : config.cipherSuites()) {
                if (candidate.version() == DtlsVersion.DTLS_1_2 && suites.contains(candidate.id())
                        && candidate.keyType().orElseThrow() == candidateCertificate.keyType()) {
                    chosen = candidate;
                    break;
                }
            }
            if (chosen != null) {
                certificate = candidateCertificate;
                break;
            }
        }
        if (chosen == null) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "the client offers no usable cipher suite");
        }
        var chosenGroup = chooseGroup(extensions);
        var pointFormats = extensions.get(EXT_EC_POINT_FORMATS);
        if (pointFormats != null && !offersUncompressedPoints(pointFormats)
                && extensions.containsKey(EXT_SUPPORTED_GROUPS)) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "ec_point_formats without the uncompressed format");
        }
        var useSrtp = extensions.get(EXT_USE_SRTP);
        // a client's MKI is declined: the answer carries an empty one (RFC 5764 section 4.1.2)
        var chosenProfile = useSrtp == null ? null : chooseProfile(readUseSrtp(useSrtp).profiles()).orElse(null);
        if (chosenProfile == null && requireSrtp) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "no SRTP profile was agreed");
        }
        var renegotiation = extensions.get(EXT_RENEGOTIATION_INFO);
        if (renegotiation != null && !Arrays.equals(renegotiation, new byte[]{0})) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "non-empty renegotiation_info in an initial handshake");
        }
        var secureRenegotiation = renegotiation != null || suites.contains(DtlsCipherSuite.EMPTY_RENEGOTIATION_INFO_SCSV);
        var customAnswers = negotiateCustomExtensions(DtlsVersion.DTLS_1_2, extensions);
        version = DtlsVersion.DTLS_1_2;
        clientRandom = random;
        sendSeq = message.messageSeq();
        clientSchemes = acceptedSchemes;
        suite = chosen;
        localCertificate = certificate;
        group = chosenGroup;
        profile = chosenProfile;
        extendedMasterSecret = extensions.containsKey(EXT_EXTENDED_MASTER_SECRET);
        serverRandom = random();
        if (support13) {
            System.arraycopy(DOWNGRADE_SENTINEL, 0, serverRandom, 24, DOWNGRADE_SENTINEL.length);
        }
        helloAccepted = true;
        connection.onVersionNegotiated(version, suite);
        connection.continueFromAcceptedHello();
        transcript.add(message);

        var hello = new TlsWriter(128).u16(DtlsVersion.DTLS_1_2.wireValue()).bytes(serverRandom).vector8(new byte[0])
                .u16(suite.id()).u8(0);
        var list = hello.open16();
        if (profile != null) {
            writeExtension(hello, EXT_USE_SRTP, useSrtp(List.of(profile)));
        }
        if (extendedMasterSecret) {
            writeExtension(hello, EXT_EXTENDED_MASTER_SECRET, new byte[0]);
        }
        if (secureRenegotiation) {
            writeExtension(hello, EXT_RENEGOTIATION_INFO, new byte[]{0});
        }
        if (extensions.containsKey(EXT_EC_POINT_FORMATS)) {
            writeExtension(hello, EXT_EC_POINT_FORMATS, new byte[]{1, 0});
        }
        writeCustomExtensions(hello, customAnswers);
        hello.close(list);
        var flight = new ArrayList<Outgoing>();
        flight.add(add(newMessage(HandshakeMessage.SERVER_HELLO, hello.toByteArray()), 0));
        flight.add(add(newMessage(HandshakeMessage.CERTIFICATE, certificate12(localCertificate)), 0));
        ephemeral = group.generate();
        var params = new TlsWriter(128).u8(3).u16(group.id()).vector8(group.encode(ephemeral.getPublic())).toByteArray();
        var keyExchange = TlsPrf.concat(params, signature(clientSchemes, TlsPrf.concat(clientRandom, serverRandom, params)));
        flight.add(add(newMessage(HandshakeMessage.SERVER_KEY_EXCHANGE, keyExchange), 0));
        var request = new TlsWriter(64).vector8(new byte[]{64, 1}).bytes(signatureAlgorithms(true)).u16(0).toByteArray();
        flight.add(add(newMessage(HandshakeMessage.CERTIFICATE_REQUEST, request), 0));
        flight.add(add(newMessage(HandshakeMessage.SERVER_HELLO_DONE, new byte[0]), 0));
        connection.sendFlight(flight, true);
    }

    /// Handles a DTLS 1.2 message after the server's first flight.
    private void onMessage12(HandshakeMessage message, long epoch) throws IOException {
        var body = message.body();
        switch (message.type()) {
            case HandshakeMessage.CERTIFICATE -> {
                requireEpoch(epoch, 0, message);
                if (peerCertificate != null) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second Certificate");
                }
                peerCertificate = acceptCertificate(readCertificate12(body));
                transcript.add(message);
            }
            case HandshakeMessage.CLIENT_KEY_EXCHANGE -> {
                requireEpoch(epoch, 0, message);
                requireCertificate();
                if (masterSecret != null) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second ClientKeyExchange");
                }
                var reader = new TlsReader(body);
                PublicKey clientKey = group.decode(reader.vector8());
                reader.expectEnd();
                var preMaster = group.agree(ephemeral, clientKey);
                transcript.add(message);
                deriveKeys12(preMaster, extendedMasterSecret);
            }
            case HandshakeMessage.CERTIFICATE_VERIFY -> {
                requireEpoch(epoch, 0, message);
                if (masterSecret == null) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "CertificateVerify before the key exchange");
                }
                if (clientVerified) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second CertificateVerify");
                }
                var reader = new TlsReader(body);
                verifySignature(reader, transcript.bytes(version), advertisedSchemes());
                reader.expectEnd();
                clientVerified = true;
                transcript.add(message);
            }
            case HandshakeMessage.FINISHED -> {
                requireEpoch(epoch, 1, message);
                if (!clientVerified) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "Finished before the client's CertificateVerify");
                }
                verifyFinished12("client finished", body);
                transcript.add(message);
                var finished = add(newMessage(HandshakeMessage.FINISHED, finished12("server finished")), 1);
                connection.setWriteEpoch(1);
                connection.sendFlight(List.of(new Outgoing.Record(RecordLayer.CHANGE_CIPHER_SPEC, 0, new byte[]{1}), finished),
                        false);
                complete = true;
            }
            default -> throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "unexpected handshake message " + message.type());
        }
    }

    /// Accepts a DTLS 1.3 `ClientHello`, or answers it with a `HelloRetryRequest`.
    ///
    /// The server keeps no state between the hellos: a `HelloRetryRequest` always carries a cookie holding the suite
    /// and group it chose and the hash of the hello it answers, authenticated under [#cookieSecret], and the second
    /// hello is accepted from that cookie alone. So a hello forged in the client's name only earns a retry request the
    /// client ignores, never a state the genuine hello has to match.
    ///
    /// Both answers carry an empty `legacy_session_id_echo`, whatever session id the hello carries: DTLS 1.3 has no
    /// middlebox compatibility mode, and a DTLS server must not echo the client's `legacy_session_id` (RFC 9147
    /// section 5).
    private void clientHello13(HandshakeMessage message, byte[] random, byte[] legacyCookie, List<Integer> suites,
                               Map<Integer, byte[]> extensions) throws IOException {
        if (legacyCookie.length != 0) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "legacy cookie in a DTLS 1.3 ClientHello");
        }
        var schemes = extensions.get(EXT_SIGNATURE_ALGORITHMS);
        if (schemes == null) {
            throw new DtlsException(DtlsAlert.MISSING_EXTENSION, "ClientHello without signature_algorithms");
        }
        var acceptedSchemes = readSignatureAlgorithms(schemes);
        // RFC 8446 section 9.2: without pre_shared_key, which this server does not support, supported_groups is
        // mandatory, and key_share comes with it
        if (!extensions.containsKey(EXT_SUPPORTED_GROUPS) && !extensions.containsKey(EXT_KEY_SHARE)) {
            throw new DtlsException(DtlsAlert.MISSING_EXTENSION, "ClientHello without supported_groups");
        }
        if (extensions.containsKey(EXT_KEY_SHARE) != extensions.containsKey(EXT_SUPPORTED_GROUPS)) {
            throw new DtlsException(DtlsAlert.MISSING_EXTENSION, "ClientHello with only one of key_share and supported_groups");
        }
        var shares = readKeyShares(extensions.get(EXT_KEY_SHARE));
        RetryCookie retry = null;
        byte[] retryCookie = null;
        var cookie = extensions.get(EXT_COOKIE);
        if (cookie != null) {
            var reader = new TlsReader(cookie);
            retryCookie = reader.vector16();
            reader.expectEnd();
            retry = openRetryCookie(retryCookie, random);
        }
        DtlsCipherSuite chosen = null;
        if (retry != null) {
            if (suites.contains(retry.suite().id())) {
                chosen = retry.suite();
            }
        } else {
            for (var candidate : config.cipherSuites()) {
                if (candidate.version() == DtlsVersion.DTLS_1_3 && suites.contains(candidate.id())) {
                    chosen = candidate;
                    break;
                }
            }
        }
        if (chosen == null) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "the client offers no DTLS 1.3 cipher suite");
        }
        DtlsNamedGroup selected = null;
        for (var candidate : config.namedGroups()) {
            if (shares.containsKey(candidate)) {
                selected = candidate;
                break;
            }
        }
        if (retry != null) {
            if (retry.group() != null && selected != retry.group()) {
                throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the second ClientHello lacks the requested key share");
            }
            if (selected == null) {
                throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "the second ClientHello is still unusable");
            }
        } else if (selected == null || config.cookieExchange()) {
            sendHelloRetryRequest(message, random, chosen, selected == null ? chooseGroup(extensions) : null);
            return;
        }
        var useSrtp = extensions.get(EXT_USE_SRTP);
        // a client's MKI is declined: the answer carries an empty one (RFC 5764 section 4.1.2)
        var chosenProfile = useSrtp == null ? null : chooseProfile(readUseSrtp(useSrtp).profiles()).orElse(null);
        if (chosenProfile == null && requireSrtp) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "no SRTP profile was agreed");
        }
        var certificate = chooseCertificate(acceptedSchemes, List.of(KeyType.EC, KeyType.RSA), DtlsVersion.DTLS_1_3)
                .orElseThrow(() -> new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "no certificate fits the client's schemes"));
        var customAnswers = negotiateCustomExtensions(DtlsVersion.DTLS_1_3, extensions);
        var keyPair = selected.generate();
        var shared = selected.agree(keyPair, shares.get(selected));
        version = DtlsVersion.DTLS_1_3;
        suite = chosen;
        clientRandom = random;
        sendSeq = message.messageSeq();
        clientSchemes = acceptedSchemes;
        profile = chosenProfile;
        localCertificate = certificate;
        helloAccepted = true;
        connection.onVersionNegotiated(version, suite);
        if (retry != null) {
            transcript.startFromMessageHash(retry.firstHelloHash());
            transcript.add(new HandshakeMessage(HandshakeMessage.SERVER_HELLO, 0,
                    helloRetryRequestBody(chosen, retry.group(), retryCookie)));
        }
        transcript.add(message);

        serverRandom = random();
        var hello = new TlsWriter(128).u16(DtlsVersion.DTLS_1_2.wireValue()).bytes(serverRandom).vector8(new byte[0])
                .u16(suite.id()).u8(0);
        var list = hello.open16();
        writeExtension(hello, EXT_SUPPORTED_VERSIONS, new TlsWriter().u16(DtlsVersion.DTLS_1_3.wireValue()).toByteArray());
        writeExtension(hello, EXT_KEY_SHARE,
                new TlsWriter().u16(selected.id()).vector16(selected.encode(keyPair.getPublic())).toByteArray());
        hello.close(list);
        var flight = new ArrayList<Outgoing>();
        flight.add(add(newMessage(HandshakeMessage.SERVER_HELLO, hello.toByteArray()), 0));
        deriveHandshakeSecrets13(shared);

        var order = encryptedFlightForTesting;
        for (var type : order == null ? ENCRYPTED_FLIGHT : order) {
            var body = switch (type) {
                case HandshakeMessage.ENCRYPTED_EXTENSIONS -> {
                    var encrypted = new TlsWriter(32);
                    var encryptedList = encrypted.open16();
                    if (profile != null) {
                        writeExtension(encrypted, EXT_USE_SRTP, useSrtp(List.of(profile)));
                    }
                    writeCustomExtensions(encrypted, customAnswers);
                    encrypted.close(encryptedList);
                    yield encrypted.toByteArray();
                }
                case HandshakeMessage.CERTIFICATE_REQUEST -> {
                    var request = new TlsWriter(64).vector8(new byte[0]);
                    var requestList = request.open16();
                    writeExtension(request, EXT_SIGNATURE_ALGORITHMS, signatureAlgorithms(false));
                    request.close(requestList);
                    yield request.toByteArray();
                }
                case HandshakeMessage.CERTIFICATE -> certificate13(new byte[0], localCertificate);
                case HandshakeMessage.CERTIFICATE_VERIFY -> signature(clientSchemes, certificateVerifyContent13(true));
                case HandshakeMessage.FINISHED -> finished13(serverHandshakeSecret);
                default -> throw new IllegalStateException("not a message of the encrypted flight: " + type);
            };
            flight.add(add(newMessage(type, body), 2));
        }
        deriveApplicationSecrets13();
        connection.records().installWrite(3, Dtls13RecordCipher.fromSecret(suite, serverApplicationSecret));
        connection.setWriteEpoch(2);
        connection.sendFlight(flight, true);
    }

    /// Sends a stateless `HelloRetryRequest` asking for a cookie and, when `group` is set, a key share.
    ///
    /// @param clientHello the hello it answers
    /// @param random      the hello's random, which the cookie binds
    /// @param chosen      the suite
    /// @param group       the group to share a key for, or `null` when the hello shares a usable one
    private void sendHelloRetryRequest(HandshakeMessage clientHello, byte[] random, DtlsCipherSuite chosen,
                                       DtlsNamedGroup group) throws IOException {
        var cookie = retryCookie(random, chosen, group, chosen.hash().hash(clientHello.tlsEncoding()));
        var retry = new HandshakeMessage(HandshakeMessage.SERVER_HELLO, clientHello.messageSeq(),
                helloRetryRequestBody(chosen, group, cookie));
        connection.sendFlight(List.of(new Outgoing.Message(retry, 0)), false);
    }

    /// {@return the body of a `HelloRetryRequest`}
    ///
    /// @param chosen the suite
    /// @param group  the requested group, or `null`
    /// @param cookie the cookie
    private static byte[] helloRetryRequestBody(DtlsCipherSuite chosen, DtlsNamedGroup group, byte[] cookie) {
        var body = new TlsWriter(128).u16(DtlsVersion.DTLS_1_2.wireValue()).bytes(HELLO_RETRY_REQUEST_RANDOM)
                .vector8(new byte[0]).u16(chosen.id()).u8(0);
        var list = body.open16();
        writeExtension(body, EXT_SUPPORTED_VERSIONS, new TlsWriter().u16(DtlsVersion.DTLS_1_3.wireValue()).toByteArray());
        if (group != null) {
            writeExtension(body, EXT_KEY_SHARE, new TlsWriter().u16(group.id()).toByteArray());
        }
        writeExtension(body, EXT_COOKIE, new TlsWriter().vector16(cookie).toByteArray());
        body.close(list);
        return body.toByteArray();
    }

    /// {@return the cookie of a `HelloRetryRequest`: the suite, the requested group (0 for none) and the hash of the
    /// first hello, followed by their HMAC under [#cookieSecret], which also covers the client random}
    ///
    /// ```text
    /// suite(2) || group(2) || hash(32 or 48) || HMAC-SHA256("hrr" || random || suite || group || hash)(32)
    /// ```
    private byte[] retryCookie(byte[] random, DtlsCipherSuite chosen, DtlsNamedGroup group, byte[] firstHelloHash) {
        var state = new TlsWriter(4 + firstHelloHash.length).u16(chosen.id()).u16(group == null ? 0 : group.id())
                .bytes(firstHelloHash).toByteArray();
        return TlsPrf.concat(state, retryCookieTag(random, state));
    }

    /// {@return the authentication tag of a `HelloRetryRequest` cookie's state}
    private byte[] retryCookieTag(byte[] random, byte[] state) {
        return HashAlgorithm.SHA256.hmac(cookieSecret, TlsPrf.concat(new byte[]{'h', 'r', 'r'}, random, state));
    }

    /// {@return the state a `HelloRetryRequest` cookie of this server carries}
    ///
    /// @param cookie the cookie the second hello echoes
    /// @param random the second hello's random, which must be the first one's
    /// @throws DtlsException with `illegal_parameter` if the cookie is not one this server issued for that random
    private RetryCookie openRetryCookie(byte[] cookie, byte[] random) throws DtlsException {
        var tagLength = HashAlgorithm.SHA256.length();
        if (cookie.length > 4 + tagLength) {
            var state = Arrays.copyOfRange(cookie, 0, cookie.length - tagLength);
            var tag = Arrays.copyOfRange(cookie, cookie.length - tagLength, cookie.length);
            if (MessageDigest.isEqual(tag, retryCookieTag(random, state))) {
                var reader = new TlsReader(state);
                var suiteId = reader.u16();
                var groupId = reader.u16();
                var hash = reader.bytes(reader.remaining());
                var chosen = DtlsCipherSuite.ofId(suiteId).orElse(null);
                if (chosen != null && hash.length == chosen.hash().length()) {
                    return new RetryCookie(chosen, groupId == 0 ? null : DtlsNamedGroup.ofId(groupId).orElse(null), hash);
                }
            }
        }
        throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "invalid cookie");
    }

    /// What a `HelloRetryRequest` cookie of this server carries.
    ///
    /// @param suite          the suite the retry request chose
    /// @param group          the group it asked a key share for, or `null`
    /// @param firstHelloHash the hash of the hello it answered, which starts the transcript
    private record RetryCookie(DtlsCipherSuite suite, DtlsNamedGroup group, byte[] firstHelloHash) {
    }

    /// Handles a DTLS 1.3 message of the client's final flight.
    private void onMessage13(HandshakeMessage message, long epoch) throws IOException {
        requireEpoch(epoch, 2, message);
        var body = message.body();
        switch (message.type()) {
            case HandshakeMessage.CERTIFICATE -> {
                if (peerCertificate != null) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second Certificate");
                }
                peerCertificate = acceptCertificate(readCertificate13(body, new byte[0]));
                transcript.add(message);
            }
            case HandshakeMessage.CERTIFICATE_VERIFY -> {
                requireCertificate();
                if (clientVerified) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second CertificateVerify");
                }
                var reader = new TlsReader(body);
                verifySignature(reader, certificateVerifyContent13(false), advertisedSchemes());
                reader.expectEnd();
                clientVerified = true;
                transcript.add(message);
            }
            case HandshakeMessage.FINISHED -> {
                if (!clientVerified) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "Finished before the client's CertificateVerify");
                }
                verifyFinished13(clientHandshakeSecret, body);
                transcript.add(message);
                connection.records().installRead(3, Dtls13RecordCipher.fromSecret(suite, clientApplicationSecret));
                connection.setWriteEpoch(3);
                complete = true;
            }
            default -> throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "unexpected handshake message " + message.type());
        }
    }

    /// {@return the answers of the extensions of the application's own to the client's hello, by type}
    ///
    /// @param negotiated the version the hello is accepted in
    /// @param offered    the hello's extensions
    /// @throws DtlsException if an extension refuses the hello, answers an extension the client did not offer, or
    ///                       returns too much data
    private Map<Integer, byte[]> negotiateCustomExtensions(DtlsVersion negotiated, Map<Integer, byte[]> offered)
            throws DtlsException {
        var extensions = config.extensions();
        if (extensions.isEmpty()) {
            return Map.of();
        }
        var answers = new LinkedHashMap<Integer, byte[]>();
        for (var extension : extensions) {
            var data = offered.get(extension.type());
            byte[] answer;
            try {
                answer = extension.negotiate(negotiated, data == null ? null : data.clone());
            } catch (DtlsException exception) {
                throw extensionFailure(extension, exception);
            }
            if (answer == null) {
                continue;
            }
            if (data == null) {
                throw new DtlsException(DtlsAlert.INTERNAL_ERROR,
                        "extension " + extension.type() + " answered although the client did not offer it");
            }
            answers.put(extension.type(), checkedExtensionData(extension, answer));
        }
        return answers;
    }

    /// {@return the key shares of a `key_share` extension, by supported group}
    private static Map<DtlsNamedGroup, PublicKey> readKeyShares(byte[] data) throws DtlsException {
        var shares = new LinkedHashMap<DtlsNamedGroup, PublicKey>();
        if (data == null) {
            return shares;
        }
        var reader = new TlsReader(data);
        var list = reader.sub16();
        reader.expectEnd();
        while (list.hasRemaining()) {
            var id = list.u16();
            var key = list.vector16();
            var group = DtlsNamedGroup.ofId(id);
            if (group.isPresent()) {
                if (shares.containsKey(group.get())) {
                    throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "key share repeated");
                }
                shares.put(group.get(), group.get().decode(key));
            }
        }
        return shares;
    }

    /// {@return the `supported_groups` code of the curve an ECDSA key is on: 23, 24 or 25 for P-256, P-384 and
    /// P-521, the only curves a certificate's key may be on}
    private static int curveGroup(ECKey key) {
        return switch (key.getParams().getCurve().getField().getFieldSize()) {
            case 256 -> 23;
            case 384 -> 24;
            default -> 25;
        };
    }

    /// {@return this side's preferred configured group among those the client supports}
    ///
    /// A client that sends no `supported_groups` gets P-256, the curve every DTLS 1.2 implementation supports, when it
    /// is configured, and the first configured group otherwise.
    private DtlsNamedGroup chooseGroup(Map<Integer, byte[]> extensions) throws DtlsException {
        var data = extensions.get(EXT_SUPPORTED_GROUPS);
        if (data == null) {
            return config.namedGroups().contains(DtlsNamedGroup.SECP256R1) ? DtlsNamedGroup.SECP256R1
                    : config.namedGroups().getFirst();
        }
        var reader = new TlsReader(data);
        var offered = readU16List(reader.sub16());
        reader.expectEnd();
        for (var group : config.namedGroups()) {
            if (offered.contains(group.id())) {
                return group;
            }
        }
        throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "no common group");
    }

    /// {@return whether an `ec_point_formats` extension lists the uncompressed format}
    ///
    /// A client that lists a curve in `supported_groups` but not this format must be refused with `illegal_parameter`,
    /// since every group this server offers is one of those curves.
    ///
    /// @throws DtlsException with `decode_error` if the list is empty or malformed
    private static boolean offersUncompressedPoints(byte[] data) throws DtlsException {
        var reader = new TlsReader(data);
        var formats = reader.sub8();
        reader.expectEnd();
        if (!formats.hasRemaining()) {
            throw new DtlsException(DtlsAlert.DECODE_ERROR, "empty ec_point_formats");
        }
        var uncompressed = false;
        while (formats.hasRemaining()) {
            uncompressed |= formats.u8() == 0;
        }
        return uncompressed;
    }

    /// {@return the DTLS 1.2 cookie of a client random}
    private byte[] cookie(byte[] random) {
        return HashAlgorithm.SHA256.hmac(cookieSecret, random);
    }

    /// {@return a flight element for a message, after adding it to the transcript}
    private Outgoing add(HandshakeMessage message, long epoch) {
        transcript.add(message);
        return new Outgoing.Message(message, epoch);
    }

    /// Fails when the client's certificate has not arrived yet.
    private void requireCertificate() throws DtlsException {
        if (peerCertificate == null) {
            throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "the client did not present its certificate");
        }
    }
}
