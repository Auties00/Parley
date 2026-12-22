package com.github.auties00.parley.dtls;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/// The client side of a DTLS handshake, negotiating DTLS 1.3 or DTLS 1.2 with one `ClientHello`.
///
/// The `ClientHello` is DTLS 1.2 compatible and, when DTLS 1.3 is configured, also carries `supported_versions` and an
/// X25519 `key_share`; the `ServerHello` decides the version. A DTLS 1.2 server may answer with a
/// `HelloVerifyRequest` and a DTLS 1.3 server with a `HelloRetryRequest` (cookie, other group, or both), each answered
/// with a new `ClientHello`.
///
/// Nothing authenticates a `HelloVerifyRequest` or a `HelloRetryRequest`, so one forged by anyone who can reach this
/// side's address must not cost the genuine answer. Every `ClientHello` sent before the `ServerHello` is kept as an
/// attempt under its message sequence number, which the server's answer repeats: an answer is processed against the
/// hello it answers, whichever hello was sent last, so the genuine server's answer to the first hello is still taken
/// after this side answered a forged retry request.
///
/// A client sends at most [HandshakeReassembler#HELLO_WINDOW] hellos, so forged retry requests must not spend them
/// either. Only the first retry request of the handshake is answered as it arrives, which keeps an unattacked cookie
/// exchange at one round trip. A later one is answered only once the server repeated it, and at most once every
/// [DtlsConfig#initialRetransmit()]: a server answers every copy of a hello it receives, with the same retry request,
/// so the hello a retry request answers stays in the flight this side retransmits, and a retry request that also
/// arrived after the copy sent before the last is the server's. A forged retry request sent once never qualifies,
/// whatever the rate it is sent at; one a sender repeats across this side's retransmissions can still spend a hello,
/// at most one per interval, which is the inherent limit of an unauthenticated exchange. Flights:
///
/// ```text
/// DTLS 1.2: ClientHello -> ServerHello Certificate ServerKeyExchange CertificateRequest ServerHelloDone
///           Certificate ClientKeyExchange CertificateVerify [ChangeCipherSpec] Finished -> [ChangeCipherSpec] Finished
/// DTLS 1.3: ClientHello -> ServerHello {EncryptedExtensions CertificateRequest Certificate CertificateVerify Finished}
///           {Certificate CertificateVerify Finished} -> [ACK]
/// ```
///
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc8422.html RFC 8422: Elliptic Curve Cryptography (ECC) Cipher Suites for Transport Layer Security (TLS) Versions 1.2 and Earlier
/// @spec https://www.rfc-editor.org/rfc/rfc5746.html RFC 5746: Transport Layer Security (TLS) Renegotiation Indication Extension
final class ClientHandshake extends Handshake {
    /// The unassigned group id of the key share [#forceGroupRetry] sends.
    static final int UNASSIGNED_GROUP = 0x7777;

    /// Test hook: when set, the first DTLS 1.3 `ClientHello` carries only a key share for an unassigned group, which
    /// forces the server to answer with a `HelloRetryRequest` naming a group.
    static volatile boolean forceGroupRetry;

    /// The extension types a DTLS 1.2 `ServerHello` may carry.
    private static final Set<Integer> SERVER_HELLO_12_EXTENSIONS =
            Set.of(EXT_USE_SRTP, EXT_EC_POINT_FORMATS, EXT_EXTENDED_MASTER_SECRET, EXT_RENEGOTIATION_INFO);

    /// The extension types a DTLS 1.3 `ServerHello` may carry.
    private static final Set<Integer> SERVER_HELLO_13_EXTENSIONS = Set.of(EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE);

    /// The extension types a `HelloRetryRequest` may carry.
    private static final Set<Integer> HELLO_RETRY_REQUEST_EXTENSIONS =
            Set.of(EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE, EXT_COOKIE);

    /// The extension types an `EncryptedExtensions` may carry.
    private static final Set<Integer> ENCRYPTED_EXTENSIONS_EXTENSIONS = Set.of(EXT_USE_SRTP, EXT_SUPPORTED_GROUPS);

    /// Whether DTLS 1.2 is offered: configured, with a configured suite.
    private final boolean offer12;

    /// Whether DTLS 1.3 is offered: configured, with a configured suite.
    private final boolean offer13;

    /// The data of the extensions of the application's own this side offers, by type, in configuration order; the
    /// same in every hello of the handshake.
    private final Map<Integer, byte[]> customOffers = new LinkedHashMap<>();

    /// The `ClientHello`s sent before the `ServerHello` was accepted, by message sequence number; emptied once it is.
    private final Map<Integer, Attempt> attempts = new HashMap<>();

    /// The attempts whose hellos the current flight carries, emptied once the `ServerHello` is accepted.
    private final List<Attempt> flightAttempts = new ArrayList<>(2);

    /// The random seed of the retry request digests, so a sender cannot choose requests whose digests collide.
    private final long digestSeed = ByteBuffer.wrap(random()).getLong();

    /// Whether a retry request was answered with a new hello, after which a retry request is answered only once the
    /// server repeated it.
    private boolean retryAnswered;

    /// The clock time the last hello was first sent.
    private long lastHelloNanos;

    /// Whether the `ServerHello` arrived.
    private boolean serverHelloReceived;

    /// The DTLS 1.2 group of the server key exchange.
    private DtlsNamedGroup group;

    /// The server's DTLS 1.2 ephemeral key.
    private PublicKey serverEphemeral;

    /// Whether the server asked for this client's certificate.
    private boolean certificateRequested;

    /// The signature schemes the server's `CertificateRequest` listed.
    private List<Integer> requestedSchemes = List.of();

    /// The key types a DTLS 1.2 `CertificateRequest` accepts.
    private List<KeyType> requestedTypes = List.of(KeyType.EC, KeyType.RSA);

    /// The DTLS 1.3 certificate request context.
    private byte[] requestContext = new byte[0];

    /// The DTLS 1.3 message the client expects next from the server, `null` before the `ServerHello`.
    private Expect13 expect13;

    /// Creates the client side.
    ///
    /// @param connection         the connection
    /// @param verifier           the verifier of the peer's certificate
    /// @param requireSrtp        whether an SRTP profile must be agreed
    ClientHandshake(DtlsConnection connection, DtlsCertificateVerifier verifier, boolean requireSrtp) {
        super(connection, verifier, requireSrtp);
        this.offer12 = offers(config, DtlsVersion.DTLS_1_2);
        this.offer13 = offers(config, DtlsVersion.DTLS_1_3);
    }

    /// {@return whether a configuration negotiates a version: it lists the version and a suite of it}
    ///
    /// @param config  the configuration
    /// @param version the version
    static boolean offers(DtlsConfig config, DtlsVersion version) {
        if (!config.versions().contains(version)) {
            return false;
        }
        for (var suite : config.cipherSuites()) {
            if (suite.version() == version) {
                return true;
            }
        }
        return false;
    }

    @Override
    boolean helloAccepted() {
        return serverHelloReceived;
    }

    @Override
    boolean unkeyedFlightsReceived() {
        return serverHelloReceived && (version == DtlsVersion.DTLS_1_3 || masterSecret != null);
    }

    @Override
    DtlsRole role() {
        return DtlsRole.CLIENT;
    }

    @Override
    void start() throws IOException {
        clientRandom = random();
        encodeCustomOffers();
        var keyShares = new EnumMap<DtlsNamedGroup, KeyPair>(DtlsNamedGroup.class);
        if (offer13 && !forceGroupRetry) {
            var first = config.namedGroups().getFirst();
            keyShares.put(first, first.generate());
        }
        sendClientHello(new byte[0], null, null, keyShares, new Transcript());
    }

    /// Asks each extension of the application's own for the data this side offers, once per handshake.
    ///
    /// @throws DtlsException if an extension refuses the handshake or returns too much data
    private void encodeCustomOffers() throws DtlsException {
        var extensions = config.extensions();
        if (extensions.isEmpty()) {
            return;
        }
        var versions = EnumSet.noneOf(DtlsVersion.class);
        if (offer12) {
            versions.add(DtlsVersion.DTLS_1_2);
        }
        if (offer13) {
            versions.add(DtlsVersion.DTLS_1_3);
        }
        var offered = java.util.Collections.unmodifiableSet(versions);
        for (var extension : extensions) {
            byte[] data;
            try {
                data = extension.encodeClientHello(offered);
            } catch (DtlsException exception) {
                throw extensionFailure(extension, exception);
            }
            if (data != null) {
                customOffers.put(extension.type(), checkedExtensionData(extension, data));
            }
        }
    }

    /// Passes the server's answer, or its absence, to each extension of the application's own this side offered.
    ///
    /// @param negotiated the negotiated version
    /// @param extensions the extensions of the server message that answers them
    /// @throws DtlsException if an extension refuses the answer
    private void decodeCustomAnswers(DtlsVersion negotiated, Map<Integer, byte[]> extensions) throws DtlsException {
        if (customOffers.isEmpty()) {
            return;
        }
        for (var extension : config.extensions()) {
            if (!customOffers.containsKey(extension.type())) {
                continue;
            }
            var answered = extensions.get(extension.type());
            try {
                extension.decodeServerResponse(negotiated, answered == null ? null : answered.clone());
            } catch (DtlsException exception) {
                throw extensionFailure(extension, exception);
            }
        }
    }

    @Override
    void onMessage(HandshakeMessage message, long epoch) throws IOException {
        if (complete) {
            return;
        }
        if (!serverHelloReceived) {
            requireEpoch(epoch, 0, message);
            var attempt = attempts.get(message.messageSeq());
            if (attempt == null) {
                throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE,
                        "a hello with message sequence " + message.messageSeq() + " answers no ClientHello");
            }
            switch (message.type()) {
                case HandshakeMessage.HELLO_VERIFY_REQUEST -> onHelloVerifyRequest(attempt, message);
                case HandshakeMessage.SERVER_HELLO -> onServerHello(attempt, message);
                default -> throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE,
                        "expected ServerHello, got message " + message.type());
            }
            return;
        }
        if (version == DtlsVersion.DTLS_1_3) {
            onMessage13(message, epoch);
        } else {
            onMessage12(message, epoch);
        }
    }

    /// Sends a `ClientHello`, as a new flight, and keeps it as an attempt.
    ///
    /// @param legacyCookie the DTLS 1.2 cookie, empty before a `HelloVerifyRequest`
    /// @param retryCookie  the DTLS 1.3 cookie of a `HelloRetryRequest`, or `null`
    /// @param retrySuite   the suite a `HelloRetryRequest` chose, or `null` when the hello answers none
    /// @param keyShares    the DTLS 1.3 key shares, by group
    /// @param transcript   the transcript before the hello, which this method takes over
    /// @return the hello
    /// @throws DtlsException if this side already sent as many hellos as the server's answers may name
    private HandshakeMessage sendClientHello(byte[] legacyCookie, byte[] retryCookie, DtlsCipherSuite retrySuite,
                                             Map<DtlsNamedGroup, KeyPair> keyShares, Transcript transcript)
            throws IOException {
        if (sendSeq >= HandshakeReassembler.HELLO_WINDOW) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "too many HelloVerifyRequests and HelloRetryRequests");
        }
        var body = new TlsWriter(512)
                .u16(DtlsVersion.DTLS_1_2.wireValue())
                .bytes(clientRandom)
                .vector8(new byte[0])
                .vector8(legacyCookie);
        var suites = body.open16();
        if (offer13) {
            for (var suite : config.cipherSuites()) {
                if (suite.version() == DtlsVersion.DTLS_1_3) {
                    body.u16(suite.id());
                }
            }
        }
        if (offer12) {
            for (var suite : config.cipherSuites()) {
                if (suite.version() == DtlsVersion.DTLS_1_2) {
                    body.u16(suite.id());
                }
            }
        }
        body.close(suites);
        body.vector8(new byte[]{0});
        var extensions = body.open16();
        writeExtension(body, EXT_SUPPORTED_GROUPS, supportedGroups());
        writeExtension(body, EXT_SIGNATURE_ALGORITHMS, signatureAlgorithms(offer12));
        if (!config.srtpProfiles().isEmpty()) {
            writeExtension(body, EXT_USE_SRTP, useSrtp(config.srtpProfiles()));
        }
        if (offer12) {
            writeExtension(body, EXT_EC_POINT_FORMATS, new byte[]{1, 0});
            writeExtension(body, EXT_EXTENDED_MASTER_SECRET, new byte[0]);
            writeExtension(body, EXT_RENEGOTIATION_INFO, new byte[]{0});
        }
        if (offer13) {
            var versions = new TlsWriter().u8(offer12 ? 4 : 2).u16(DtlsVersion.DTLS_1_3.wireValue());
            if (offer12) {
                versions.u16(DtlsVersion.DTLS_1_2.wireValue());
            }
            writeExtension(body, EXT_SUPPORTED_VERSIONS, versions.toByteArray());
            var shares = new TlsWriter();
            var list = shares.open16();
            for (var entry : keyShares.entrySet()) {
                shares.u16(entry.getKey().id()).vector16(entry.getKey().encode(entry.getValue().getPublic()));
            }
            if (keyShares.isEmpty()) {
                shares.u16(UNASSIGNED_GROUP).vector16(random());
            }
            shares.close(list);
            writeExtension(body, EXT_KEY_SHARE, shares.toByteArray());
            if (retryCookie != null) {
                writeExtension(body, EXT_COOKIE, new TlsWriter().vector16(retryCookie).toByteArray());
            }
        }
        writeCustomExtensions(body, customOffers);
        body.close(extensions);
        var hello = newMessage(HandshakeMessage.CLIENT_HELLO, body.toByteArray());
        transcript.add(hello);
        var attempt = new Attempt(hello, legacyCookie, retrySuite, keyShares, transcript);
        attempts.put(hello.messageSeq(), attempt);
        retryAnswered |= hello.messageSeq() > 0;
        lastHelloNanos = config.clock().nanos();
        flightAttempts.clear();
        flightAttempts.add(attempt);
        connection.sendFlight(List.of(new Outgoing.Message(hello, 0)), true);
        return hello;
    }

    @Override
    void onFlightSent() {
        for (var attempt : flightAttempts) {
            attempt.sent();
        }
    }

    /// {@return whether a retry request no hello answered yet may be answered with a new one now}
    ///
    /// The first retry request of the handshake may; a later one once it arrived after an earlier copy of the hello
    /// it answers than the last one sent, and [DtlsConfig#initialRetransmit()] after the last hello. A request that may
    /// not is remembered, and the hello it answers is kept in the flight, so the server's answer to the next copy
    /// shows whether it repeats it.
    ///
    /// @param attempt the attempt the request answers
    /// @param request the retry request
    private boolean mayAnswer(Attempt attempt, HandshakeMessage request) {
        if (!retryAnswered) {
            return true;
        }
        var digest = digest(request);
        var repeated = attempt.received(digest);
        if (repeated && config.clock().nanos() - lastHelloNanos >= config.initialRetransmit().toNanos()) {
            return true;
        }
        if (!flightAttempts.contains(attempt)) {
            flightAttempts.add(attempt);
            connection.extendFlight(new Outgoing.Message(attempt.hello, 0));
        }
        return false;
    }

    /// {@return a 64-bit digest of a retry request, never 0}
    private long digest(HandshakeMessage request) {
        var hash = digestSeed ^ request.type();
        for (var value : request.body()) {
            hash = (hash ^ (value & 0xFF)) * 0x100000001B3L;
        }
        hash ^= hash >>> 33;
        hash *= 0xFF51AFD7ED558CCDL;
        hash ^= hash >>> 33;
        return hash == 0 ? 1 : hash;
    }

    /// Answers a DTLS 1.2 `HelloVerifyRequest` with a `ClientHello` carrying its cookie, which restarts the
    /// transcript.
    private void onHelloVerifyRequest(Attempt attempt, HandshakeMessage message) throws IOException {
        if (!offer12) {
            throw new DtlsException(DtlsAlert.PROTOCOL_VERSION, "a DTLS 1.2 HelloVerifyRequest to a DTLS 1.3-only client");
        }
        if (attempt.retrySuite != null) {
            throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "unexpected HelloVerifyRequest");
        }
        var reader = new TlsReader(message.body());
        reader.u16();
        var cookie = reader.vector8();
        reader.expectEnd();
        if (cookie.length == 0) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "HelloVerifyRequest without a cookie");
        }
        if (resendAnswer(attempt, message) || !mayAnswer(attempt, message)) {
            return;
        }
        attempt.answered(message, sendClientHello(cookie, null, null, attempt.keyShares, new Transcript()));
    }

    /// Sends again the hello that already answered a repeated `HelloVerifyRequest` or `HelloRetryRequest`, as the
    /// server repeats one when this side's answer was lost, keeping it in the flight; the flight goes out at most once
    /// every half [DtlsConfig#initialRetransmit()] this way, so repeating a forged request costs a sender more than it
    /// costs this side.
    ///
    /// @return whether `message` repeats an answered one
    private boolean resendAnswer(Attempt attempt, HandshakeMessage message) throws IOException {
        var answer = attempt.answerTo(message);
        if (answer == null) {
            return false;
        }
        var answering = attempts.get(answer.messageSeq());
        if (answering != null && !flightAttempts.contains(answering)) {
            flightAttempts.add(answering);
            connection.extendFlight(new Outgoing.Message(answer, 0));
        }
        connection.retransmitForRepeat();
        return true;
    }

    /// Handles a `ServerHello` or a `HelloRetryRequest` answering one of this side's hellos.
    private void onServerHello(Attempt attempt, HandshakeMessage message) throws IOException {
        var reader = new TlsReader(message.body());
        var legacyVersion = reader.u16();
        var random = reader.bytes(32);
        var sessionId = reader.vector8();
        var suiteId = reader.u16();
        var compression = reader.u8();
        var extensions = readExtensions(reader);
        if (compression != 0) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the server chose compression");
        }
        var chosenSuite = DtlsCipherSuite.ofId(suiteId)
                .filter(config.cipherSuites()::contains)
                .orElseThrow(() -> new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the server chose an unoffered suite"));
        var supportedVersion = extensions.get(EXT_SUPPORTED_VERSIONS);
        if (supportedVersion != null) {
            if (!offer13) {
                throw new DtlsException(DtlsAlert.UNSUPPORTED_EXTENSION, "the server sent unoffered extension " + EXT_SUPPORTED_VERSIONS);
            }
            var selected = new TlsReader(supportedVersion);
            var wire = selected.u16();
            selected.expectEnd();
            if (wire != DtlsVersion.DTLS_1_3.wireValue() || legacyVersion != DtlsVersion.DTLS_1_2.wireValue()) {
                throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the server selected an unoffered version");
            }
            if (chosenSuite.version() != DtlsVersion.DTLS_1_3 || sessionId.length != 0) {
                throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "invalid DTLS 1.3 ServerHello");
            }
            if (Arrays.equals(random, HELLO_RETRY_REQUEST_RANDOM)) {
                onHelloRetryRequest(attempt, message, chosenSuite, extensions);
                return;
            }
            serverHello13(attempt, message, random, chosenSuite, extensions);
            return;
        }
        if (!offer12 || legacyVersion != DtlsVersion.DTLS_1_2.wireValue() || chosenSuite.version() != DtlsVersion.DTLS_1_2
                || attempt.retrySuite != null) {
            throw new DtlsException(DtlsAlert.PROTOCOL_VERSION, "the server chose an unoffered version or suite");
        }
        if (offer13 && Arrays.equals(random, 24, 31, DOWNGRADE_SENTINEL, 0, 7)
                && (random[31] == 0x00 || random[31] == 0x01)) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "DTLS 1.3 downgrade detected");
        }
        serverHello12(attempt, message, random, chosenSuite, extensions);
    }

    /// Handles a DTLS 1.3 `HelloRetryRequest`: sends a new `ClientHello` whose transcript replaces the hello it
    /// answers with its hash.
    private void onHelloRetryRequest(Attempt attempt, HandshakeMessage message, DtlsCipherSuite chosenSuite,
                                     Map<Integer, byte[]> extensions) throws IOException {
        if (attempt.retrySuite != null) {
            throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second HelloRetryRequest");
        }
        checkExtensions(extensions, HELLO_RETRY_REQUEST_EXTENSIONS, false);
        DtlsNamedGroup requested = null;
        var keyShare = extensions.get(EXT_KEY_SHARE);
        if (keyShare != null) {
            var reader = new TlsReader(keyShare);
            requested = DtlsNamedGroup.ofId(reader.u16())
                    .filter(config.namedGroups()::contains)
                    .orElseThrow(() -> new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the server selected an unoffered group"));
            reader.expectEnd();
            if (attempt.keyShares.containsKey(requested)) {
                throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "HelloRetryRequest for a group already shared");
            }
        }
        byte[] retryCookie = null;
        var cookie = extensions.get(EXT_COOKIE);
        if (cookie != null) {
            var reader = new TlsReader(cookie);
            retryCookie = reader.vector16();
            reader.expectEnd();
        }
        if (requested == null && retryCookie == null) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "HelloRetryRequest changes nothing");
        }
        if (resendAnswer(attempt, message) || !mayAnswer(attempt, message)) {
            return;
        }
        var keyShares = attempt.keyShares;
        if (requested != null) {
            keyShares = new EnumMap<>(DtlsNamedGroup.class);
            keyShares.put(requested, requested.generate());
        }
        var transcript = attempt.transcript.copy();
        transcript.replaceWithMessageHash(chosenSuite.hash());
        transcript.add(message);
        attempt.answered(message, sendClientHello(attempt.legacyCookie, retryCookie, chosenSuite, keyShares, transcript));
    }

    /// Commits to the hello a `ServerHello` answers: its transcript and message sequence become the handshake's, and
    /// it becomes the flight this side retransmits until the server's flight arrives, since a later hello answered a
    /// retry request the server did not send. A DTLS 1.3 `ServerHello` then cancels that flight.
    private void acceptAttempt(Attempt attempt) {
        transcript.setTo(attempt.transcript);
        sendSeq = attempt.hello.messageSeq() + 1;
        attempts.clear();
        if (flightAttempts.size() != 1 || flightAttempts.getFirst() != attempt) {
            connection.replaceFlight(List.of(new Outgoing.Message(attempt.hello, 0)));
        }
        flightAttempts.clear();
    }

    /// Handles a DTLS 1.3 `ServerHello`: derives and installs the handshake keys.
    private void serverHello13(Attempt attempt, HandshakeMessage message, byte[] random, DtlsCipherSuite chosenSuite,
                               Map<Integer, byte[]> extensions) throws IOException {
        if (attempt.retrySuite != null && attempt.retrySuite != chosenSuite) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the ServerHello changed the HelloRetryRequest suite");
        }
        checkExtensions(extensions, SERVER_HELLO_13_EXTENSIONS, false);
        var share = extensions.get(EXT_KEY_SHARE);
        if (share == null) {
            throw new DtlsException(DtlsAlert.MISSING_EXTENSION, "DTLS 1.3 ServerHello without key_share");
        }
        var reader = new TlsReader(share);
        var selected = DtlsNamedGroup.ofId(reader.u16()).filter(attempt.keyShares::containsKey)
                .orElseThrow(() -> new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the server shared an unoffered group"));
        var serverKey = selected.decode(reader.vector16());
        reader.expectEnd();
        var shared = selected.agree(attempt.keyShares.get(selected), serverKey);
        acceptAttempt(attempt);
        // the ServerHello implicitly acknowledges the hello (RFC 9147 section 7.2): the rest of the server's flight is
        // recovered by ACKs and the server's own retransmissions
        connection.cancelFlight();
        version = DtlsVersion.DTLS_1_3;
        suite = chosenSuite;
        serverRandom = random;
        serverHelloReceived = true;
        connection.onVersionNegotiated(version, suite);
        transcript.add(message);
        deriveHandshakeSecrets13(shared);
        connection.setWriteEpoch(2);
        expect13 = Expect13.ENCRYPTED_EXTENSIONS;
    }

    /// {@return the one profile a server's `use_srtp` names}
    ///
    /// This client offers an empty `srtp_mki`, so a server that answers with one is refused, as RFC 5764 section 4.1.1
    /// requires of any MKI other than the one offered.
    ///
    /// @param useSrtp the server's extension
    /// @throws DtlsException with `illegal_parameter` if the server names anything but one offered profile and no MKI
    /// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
    private SrtpProfile chosenProfile(UseSrtp useSrtp) throws DtlsException {
        if (useSrtp.listed() != 1 || useSrtp.profiles().size() != 1
                || !config.srtpProfiles().contains(useSrtp.profiles().getFirst())) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the server chose an unoffered SRTP profile");
        }
        if (useSrtp.mki().length != 0) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "the server answered with an SRTP MKI this client did not offer");
        }
        return useSrtp.profiles().getFirst();
    }

    /// Refuses an extension of a server message that no `ClientHello` of this side offers, or that the message may not
    /// carry.
    ///
    /// A `cookie` counts as offered whenever DTLS 1.3 is, since a `HelloRetryRequest` may carry one unrequested. An
    /// extension of the application's own counts as offered when this side sent it, and may only answer in the
    /// DTLS 1.2 `ServerHello` or the `EncryptedExtensions`.
    ///
    /// @param extensions    the message's extensions
    /// @param allowed       the extension types of this library the message may carry
    /// @param customAllowed whether the message may carry the answers to extensions of the application's own
    /// @throws DtlsException with `unsupported_extension` for a type this side never offers, or `illegal_parameter` for
    ///                       an offered type the message may not carry
    /// @spec https://www.rfc-editor.org/rfc/rfc5246.html RFC 5246: The Transport Layer Security (TLS) Protocol Version 1.2
    /// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
    private void checkExtensions(Map<Integer, byte[]> extensions, Set<Integer> allowed, boolean customAllowed)
            throws DtlsException {
        for (var type : extensions.keySet()) {
            var custom = customOffers.containsKey(type);
            var offered = custom || switch (type) {
                case EXT_SUPPORTED_GROUPS, EXT_SIGNATURE_ALGORITHMS -> true;
                case EXT_USE_SRTP -> !config.srtpProfiles().isEmpty();
                case EXT_EC_POINT_FORMATS, EXT_EXTENDED_MASTER_SECRET, EXT_RENEGOTIATION_INFO -> offer12;
                case EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE, EXT_COOKIE -> offer13;
                default -> false;
            };
            if (!offered) {
                throw new DtlsException(DtlsAlert.UNSUPPORTED_EXTENSION, "the server sent unoffered extension " + type);
            }
            if (custom ? !customAllowed : !allowed.contains(type)) {
                throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "extension " + type + " in the wrong message");
            }
        }
    }

    /// Handles a DTLS 1.2 `ServerHello`.
    private void serverHello12(Attempt attempt, HandshakeMessage message, byte[] random, DtlsCipherSuite chosenSuite,
                               Map<Integer, byte[]> extensions) throws IOException {
        checkExtensions(extensions, SERVER_HELLO_12_EXTENSIONS, true);
        var useSrtp = extensions.get(EXT_USE_SRTP);
        var chosenProfile = useSrtp == null ? null : chosenProfile(readUseSrtp(useSrtp));
        var renegotiation = extensions.get(EXT_RENEGOTIATION_INFO);
        if (renegotiation != null && !Arrays.equals(renegotiation, new byte[]{0})) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "non-empty renegotiation_info in an initial handshake");
        }
        if (chosenProfile == null && requireSrtp) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "no SRTP profile was agreed");
        }
        decodeCustomAnswers(DtlsVersion.DTLS_1_2, extensions);
        acceptAttempt(attempt);
        profile = chosenProfile;
        extendedMasterSecret = extensions.containsKey(EXT_EXTENDED_MASTER_SECRET);
        version = DtlsVersion.DTLS_1_2;
        suite = chosenSuite;
        serverRandom = random;
        serverHelloReceived = true;
        connection.onVersionNegotiated(version, suite);
        transcript.add(message);
    }

    /// Handles a DTLS 1.2 message after the `ServerHello`.
    private void onMessage12(HandshakeMessage message, long epoch) throws IOException {
        var body = message.body();
        switch (message.type()) {
            case HandshakeMessage.CERTIFICATE -> {
                requireEpoch(epoch, 0, message);
                if (peerCertificate != null) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second Certificate");
                }
                var certificate = acceptCertificate(readCertificate12(body));
                var keyType = KeyType.of(certificate.getPublicKey());
                var suiteKeyType = suite.keyType().orElseThrow();
                // RFC 8422 sections 2 and 5.1.1: an ECDHE_ECDSA server may present an EdDSA certificate
                if (keyType != suiteKeyType && !(keyType == KeyType.ED25519 && suiteKeyType == KeyType.EC)) {
                    throw new DtlsException(DtlsAlert.UNSUPPORTED_CERTIFICATE, "certificate key does not fit the suite");
                }
                peerCertificate = certificate;
                transcript.add(message);
            }
            case HandshakeMessage.SERVER_KEY_EXCHANGE -> {
                requireEpoch(epoch, 0, message);
                requireCertificate();
                if (serverEphemeral != null) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second ServerKeyExchange");
                }
                var reader = new TlsReader(body);
                if (reader.u8() != 3) {
                    throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "server key exchange is not a named curve");
                }
                var chosen = DtlsNamedGroup.ofId(reader.u16())
                        .filter(config.namedGroups()::contains)
                        .orElseThrow(() -> new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "server chose an unoffered group"));
                var point = reader.vector8();
                var params = Arrays.copyOfRange(body, 0, reader.position());
                verifySignature(reader, TlsPrf.concat(clientRandom, serverRandom, params), advertisedSchemes());
                reader.expectEnd();
                serverEphemeral = chosen.decode(point);
                group = chosen;
                transcript.add(message);
            }
            case HandshakeMessage.CERTIFICATE_REQUEST -> {
                requireEpoch(epoch, 0, message);
                requireKeyExchange(message);
                if (certificateRequested) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "a second CertificateRequest");
                }
                var reader = new TlsReader(body);
                var types = new ArrayList<KeyType>();
                for (var type : reader.vector8()) {
                    switch (type) {
                        case 64 -> types.add(KeyType.EC);
                        case 1 -> types.add(KeyType.RSA);
                        default -> {
                        }
                    }
                }
                requestedSchemes = readU16List(reader.sub16());
                reader.vector16();
                reader.expectEnd();
                requestedTypes = types;
                certificateRequested = true;
                transcript.add(message);
            }
            case HandshakeMessage.SERVER_HELLO_DONE -> {
                requireEpoch(epoch, 0, message);
                requireKeyExchange(message);
                if (body.length != 0) {
                    throw new DtlsException(DtlsAlert.DECODE_ERROR, "ServerHelloDone with a body");
                }
                var ephemeral = group.generate();
                var preMaster = group.agree(ephemeral, serverEphemeral);
                transcript.add(message);
                sendFinalFlight12(ephemeral, preMaster);
            }
            case HandshakeMessage.FINISHED -> {
                requireEpoch(epoch, 1, message);
                if (masterSecret == null) {
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "Finished before the key exchange");
                }
                verifyFinished12("server finished", body);
                transcript.add(message);
                complete = true;
            }
            default -> throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "unexpected handshake message " + message.type());
        }
    }

    /// Sends the DTLS 1.2 client's second flight.
    ///
    /// @param ephemeral the ephemeral key pair the `ClientKeyExchange` carries
    /// @param preMaster the ECDHE secret agreed with it, wiped afterwards
    private void sendFinalFlight12(KeyPair ephemeral, byte[] preMaster) throws IOException {
        var flight = new ArrayList<Outgoing>();
        if (certificateRequested) {
            localCertificate = chooseCertificate(requestedSchemes, requestedTypes, version).orElse(null);
            var certificate = newMessage(HandshakeMessage.CERTIFICATE, certificate12(localCertificate));
            transcript.add(certificate);
            flight.add(new Outgoing.Message(certificate, 0));
        }
        var exchange = newMessage(HandshakeMessage.CLIENT_KEY_EXCHANGE,
                new TlsWriter(100).vector8(group.encode(ephemeral.getPublic())).toByteArray());
        transcript.add(exchange);
        flight.add(new Outgoing.Message(exchange, 0));
        deriveKeys12(preMaster, extendedMasterSecret);
        if (localCertificate != null) {
            var verify = newMessage(HandshakeMessage.CERTIFICATE_VERIFY,
                    signature(requestedSchemes, transcript.bytes(version)));
            transcript.add(verify);
            flight.add(new Outgoing.Message(verify, 0));
        }
        flight.add(new Outgoing.Record(RecordLayer.CHANGE_CIPHER_SPEC, 0, new byte[]{1}));
        var finished = newMessage(HandshakeMessage.FINISHED, finished12("client finished"));
        transcript.add(finished);
        flight.add(new Outgoing.Message(finished, 1));
        connection.setWriteEpoch(1);
        connection.sendFlight(flight, true);
    }

    /// Handles a DTLS 1.3 message after the `ServerHello`, in the order RFC 8446 section 4 requires: any other order,
    /// a missing `EncryptedExtensions` included, fails with `unexpected_message`.
    private void onMessage13(HandshakeMessage message, long epoch) throws IOException {
        requireEpoch(epoch, 2, message);
        var body = message.body();
        switch (message.type()) {
            case HandshakeMessage.ENCRYPTED_EXTENSIONS -> {
                requireState13(message, Expect13.ENCRYPTED_EXTENSIONS);
                var reader = new TlsReader(body);
                var extensions = readExtensions(reader);
                checkExtensions(extensions, ENCRYPTED_EXTENSIONS_EXTENSIONS, true);
                var useSrtp = extensions.get(EXT_USE_SRTP);
                if (useSrtp != null) {
                    profile = chosenProfile(readUseSrtp(useSrtp));
                }
                checkSrtp();
                decodeCustomAnswers(DtlsVersion.DTLS_1_3, extensions);
                transcript.add(message);
                expect13 = Expect13.CERTIFICATE_OR_REQUEST;
            }
            case HandshakeMessage.CERTIFICATE_REQUEST -> {
                requireState13(message, Expect13.CERTIFICATE_OR_REQUEST);
                var reader = new TlsReader(body);
                requestContext = reader.vector8();
                var extensions = readExtensions(reader);
                var schemes = extensions.get(EXT_SIGNATURE_ALGORITHMS);
                if (schemes == null) {
                    throw new DtlsException(DtlsAlert.MISSING_EXTENSION, "CertificateRequest without signature_algorithms");
                }
                requestedSchemes = readSignatureAlgorithms(schemes);
                certificateRequested = true;
                transcript.add(message);
                expect13 = Expect13.CERTIFICATE;
            }
            case HandshakeMessage.CERTIFICATE -> {
                requireState13(message, Expect13.CERTIFICATE_OR_REQUEST, Expect13.CERTIFICATE);
                peerCertificate = acceptCertificate(readCertificate13(body, new byte[0]));
                transcript.add(message);
                expect13 = Expect13.CERTIFICATE_VERIFY;
            }
            case HandshakeMessage.CERTIFICATE_VERIFY -> {
                requireState13(message, Expect13.CERTIFICATE_VERIFY);
                requireCertificate();
                var reader = new TlsReader(body);
                verifySignature(reader, certificateVerifyContent13(true), advertisedSchemes());
                reader.expectEnd();
                transcript.add(message);
                expect13 = Expect13.FINISHED;
            }
            case HandshakeMessage.FINISHED -> {
                requireState13(message, Expect13.FINISHED);
                checkSrtp();
                verifyFinished13(serverHandshakeSecret, body);
                transcript.add(message);
                expect13 = Expect13.DONE;
                deriveApplicationSecrets13();
                sendFinalFlight13();
            }
            default -> throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "unexpected handshake message " + message.type());
        }
    }

    /// Sends the DTLS 1.3 client's final flight and installs the application keys.
    private void sendFinalFlight13() throws IOException {
        var flight = new ArrayList<Outgoing>();
        if (certificateRequested) {
            localCertificate = chooseCertificate(requestedSchemes, List.of(KeyType.EC, KeyType.RSA), version)
                    .orElse(null);
            var certificate = newMessage(HandshakeMessage.CERTIFICATE, certificate13(requestContext, localCertificate));
            transcript.add(certificate);
            flight.add(new Outgoing.Message(certificate, 2));
            if (localCertificate != null) {
                var verify = newMessage(HandshakeMessage.CERTIFICATE_VERIFY,
                        signature(requestedSchemes, certificateVerifyContent13(false)));
                transcript.add(verify);
                flight.add(new Outgoing.Message(verify, 2));
            }
        }
        var finished = newMessage(HandshakeMessage.FINISHED, finished13(clientHandshakeSecret));
        transcript.add(finished);
        flight.add(new Outgoing.Message(finished, 2));
        connection.sendFlight(flight, true);
        var records = connection.records();
        records.installWrite(3, Dtls13RecordCipher.fromSecret(suite, clientApplicationSecret));
        records.installRead(3, Dtls13RecordCipher.fromSecret(suite, serverApplicationSecret));
        connection.setWriteEpoch(3);
        complete = true;
    }

    /// Fails unless the server's `ServerKeyExchange` was processed and its `ServerHelloDone` was not: a DTLS 1.2
    /// `CertificateRequest` and `ServerHelloDone` may only arrive between the two.
    ///
    /// @param message the message
    /// @throws DtlsException with `unexpected_message` otherwise
    private void requireKeyExchange(HandshakeMessage message) throws DtlsException {
        if (serverEphemeral == null) {
            throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE,
                    "handshake message " + message.type() + " before the key exchange");
        }
        if (masterSecret != null) {
            throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE,
                    "handshake message " + message.type() + " after ServerHelloDone");
        }
    }

    /// Fails when the server's certificate has not arrived yet.
    private void requireCertificate() throws DtlsException {
        if (peerCertificate == null) {
            throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "the server did not present its certificate");
        }
    }

    /// Fails unless a DTLS 1.3 server message arrived in the position the handshake expects it.
    ///
    /// @param message  the message
    /// @param accepted the states in which it may arrive
    /// @throws DtlsException with `unexpected_message` otherwise
    private void requireState13(HandshakeMessage message, Expect13... accepted) throws DtlsException {
        for (var state : accepted) {
            if (expect13 == state) {
                return;
            }
        }
        throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE,
                "handshake message " + message.type() + " out of order, expected " + expect13);
    }

    /// One `ClientHello` sent before the `ServerHello` was accepted, with what it carried, so that an answer to it is
    /// processed against it.
    private static final class Attempt {
        /// The hello.
        private final HandshakeMessage hello;

        /// The DTLS 1.2 cookie it carried, empty for none.
        private final byte[] legacyCookie;

        /// The suite of the `HelloRetryRequest` it answers, or `null` when it answers none.
        private final DtlsCipherSuite retrySuite;

        /// The DTLS 1.3 key shares it carried, by group.
        private final Map<DtlsNamedGroup, KeyPair> keyShares;

        /// The transcript up to and including the hello.
        private final Transcript transcript;

        /// The retry requests answering it, each with the hello this side answered it with.
        private final List<HandshakeMessage[]> answers = new ArrayList<>(1);

        /// The digests of the unanswered retry requests received after the copy of the hello sent before the last,
        /// or `null` before any.
        private DigestSet earlier;

        /// The digests of the unanswered retry requests received since the last copy of the hello was sent, or
        /// `null` before any.
        private DigestSet latest;

        /// Creates an attempt.
        private Attempt(HandshakeMessage hello, byte[] legacyCookie, DtlsCipherSuite retrySuite,
                        Map<DtlsNamedGroup, KeyPair> keyShares, Transcript transcript) {
            this.hello = hello;
            this.legacyCookie = legacyCookie;
            this.retrySuite = retrySuite;
            this.keyShares = keyShares;
            this.transcript = transcript;
        }

        /// Records the hello sent in answer to a retry request.
        private void answered(HandshakeMessage request, HandshakeMessage answer) {
            answers.add(new HandshakeMessage[]{request, answer});
        }

        /// Notes that a copy of the hello was sent: what arrived since the last copy now arrived after an earlier one.
        private void sent() {
            var reused = earlier;
            earlier = latest;
            latest = reused;
            if (latest != null) {
                latest.clear();
            }
        }

        /// Records an unanswered retry request.
        ///
        /// @param digest its digest
        /// @return whether it also arrived after an earlier copy of the hello than the last one sent
        private boolean received(long digest) {
            if (latest == null) {
                latest = new DigestSet();
            }
            latest.add(digest);
            return earlier != null && earlier.contains(digest);
        }

        /// {@return the hello sent in answer to a retry request of the same type and body, or `null`}
        private HandshakeMessage answerTo(HandshakeMessage request) {
            for (var entry : answers) {
                if (entry[0].type() == request.type() && Arrays.equals(entry[0].body(), request.body())) {
                    return entry[1];
                }
            }
            return null;
        }
    }

    /// A bounded set of retry request digests: past [#CAPACITY] it records nothing more, so a flood of forged requests
    /// fills it only with the ones that arrived first after a hello, which a server's answer, one round trip after
    /// the hello, is among unless the flood is faster than [#CAPACITY] requests per round trip.
    private static final class DigestSet {
        /// The most digests recorded.
        private static final int CAPACITY = 512;

        /// The open-addressing table, twice [#CAPACITY], with 0 for a free slot.
        private final long[] table = new long[CAPACITY * 2];

        /// How many digests are recorded.
        private int size;

        /// Records a digest, unless the set is full.
        private void add(long digest) {
            if (size >= CAPACITY) {
                return;
            }
            var mask = table.length - 1;
            for (var slot = (int) digest & mask; ; slot = (slot + 1) & mask) {
                if (table[slot] == digest) {
                    return;
                }
                if (table[slot] == 0) {
                    table[slot] = digest;
                    size++;
                    return;
                }
            }
        }

        /// {@return whether a digest is recorded}
        private boolean contains(long digest) {
            var mask = table.length - 1;
            for (var slot = (int) digest & mask; table[slot] != 0; slot = (slot + 1) & mask) {
                if (table[slot] == digest) {
                    return true;
                }
            }
            return false;
        }

        /// Forgets every digest.
        private void clear() {
            if (size > 0) {
                Arrays.fill(table, 0);
                size = 0;
            }
        }
    }

    /// What a DTLS 1.3 client expects next from the server's encrypted flight, which RFC 8446 section 4 fixes as
    /// `EncryptedExtensions`, an optional `CertificateRequest`, `Certificate`, `CertificateVerify` and `Finished`.
    private enum Expect13 {
        /// `EncryptedExtensions`, which must follow the `ServerHello`.
        ENCRYPTED_EXTENSIONS,

        /// `CertificateRequest` or `Certificate`.
        CERTIFICATE_OR_REQUEST,

        /// `Certificate`, after a `CertificateRequest`.
        CERTIFICATE,

        /// `CertificateVerify`.
        CERTIFICATE_VERIFY,

        /// `Finished`.
        FINISHED,

        /// Nothing: the server's flight is complete.
        DONE
    }
}
