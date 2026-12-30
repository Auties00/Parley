package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/// A handshake between a lying endpoint of this library and an honest one, both run message by message without the
/// record layer, so the liar's flights can be rewritten before the victim reads them.
///
/// The liar is this library's own handshake with a fault hook on its sending side: a [Lie] picks the certificate it
/// presents and rewrites its flights. The property under test is the victim's refusal, so a bug mirrored on both sides
/// cannot hide it: the liar is wrong on purpose, and the victim must say no. To keep the lie the only reason to refuse,
/// the liar stays consistent with what it sent: a rewritten or removed message is rewritten or removed in the liar's
/// own transcript too, and every `CertificateVerify` and `Finished` after it in the same flight is computed again over
/// the transcript as the victim sees it, unless the lie rewrote that message itself. A lie whose victim accepts the
/// change (the controls of the tests) therefore completes the handshake on both sides.
///
/// The pump delivers each new flight of one side to the other, in order, until neither side sends anything new, one of
/// them refuses a message, or a round limit is reached; it records every message each side sent.
///
/// Every identity of a run, honest or the attacker's, has the key type of its [KeyFlavor], so each forgery runs over
/// each signature path the library verifies: ECDSA, RSASSA-PSS and, in DTLS 1.2, RSASSA-PKCS1-v1_5.
final class LyingPeer {
    /// The honest client identity of the ECDSA flavor, the one a victim server expects.
    static final DtlsCertificate HONEST_CLIENT = KeyFlavor.EC.honest(DtlsRole.CLIENT);

    /// The honest server identity of the ECDSA flavor, the one a victim client expects.
    static final DtlsCertificate HONEST_SERVER = KeyFlavor.EC.honest(DtlsRole.SERVER);

    /// The attacker's own identity of the ECDSA flavor, whose key it holds.
    static final DtlsCertificate ATTACKER = KeyFlavor.EC.attacker();

    /// A key the attacker holds that belongs to no certificate the victim knows.
    static final PrivateKey ATTACKER_KEY = ATTACKER.privateKey();

    /// The key type of every identity of a run, and the signature scheme the liar signs with.
    enum KeyFlavor {
        /// ECDSA P-256 keys, signed with `ecdsa_secp256r1_sha256` (0x0403).
        EC("ecdsa", 0x0403, null),
        /// RSA-2048 keys, signed with `rsa_pss_rsae_sha256` (0x0804), the RSA scheme both versions allow.
        RSA_PSS("rsa-pss", 0x0804, null),
        /// RSA-2048 keys, signed with `rsa_pkcs1_sha256` (0x0401), which only DTLS 1.2 allows (RFC 8446 section
        /// 4.2.3); the liar prefers it, so the victim's PKCS #1 v1.5 verification is the one under test.
        RSA_PKCS1("rsa-pkcs1", 0x0401, List.of(DtlsSignatureScheme.RSA_PKCS1_SHA256,
                DtlsSignatureScheme.RSA_PKCS1_SHA384, DtlsSignatureScheme.RSA_PKCS1_SHA512,
                DtlsSignatureScheme.RSA_PSS_RSAE_SHA256, DtlsSignatureScheme.ECDSA_SECP256R1_SHA256));

        /// The case name.
        final String id;

        /// The IANA code of the scheme the liar signs with (RFC 8446 section 4.2.3).
        final int scheme;

        /// The schemes the liar offers and signs with, in preference order, or `null` for the default.
        final List<DtlsSignatureScheme> liarSchemes;

        /// The honest client, the honest server and the attacker, made on first use.
        private volatile DtlsCertificate[] identities;

        KeyFlavor(String id, int scheme, List<DtlsSignatureScheme> liarSchemes) {
            this.id = id;
            this.scheme = scheme;
            this.liarSchemes = liarSchemes;
        }

        /// {@return why the flavor does not apply to a version, or `null` when it does}
        String notApplicable(DtlsVersion version) {
            return this == RSA_PKCS1 && version == DtlsVersion.DTLS_1_3
                    ? "RFC 8446 section 4.2.3: RSASSA-PKCS1-v1_5 signs no handshake message in (D)TLS 1.3" : null;
        }

        /// {@return the honest identity of a role}
        DtlsCertificate honest(DtlsRole role) {
            return identities()[role == DtlsRole.CLIENT ? 0 : 1];
        }

        /// {@return the attacker's own identity}
        DtlsCertificate attacker() {
            return identities()[2];
        }

        /// {@return a key of this flavor's type that belongs to no certificate the victim knows}
        PrivateKey attackerKey() {
            return attacker().privateKey();
        }

        private DtlsCertificate[] identities() {
            var result = identities;
            if (result == null) {
                synchronized (this) {
                    result = identities;
                    if (result == null) {
                        result = new DtlsCertificate[3];
                        for (var index = 0; index < 3; index++) {
                            result[index] = this == EC ? DtlsCertificate.generateEcdsa() : DtlsCertificate.generateRsa();
                        }
                        identities = result;
                    }
                }
            }
            return result;
        }
    }

    /// The most flights the pump delivers, far above the six of a handshake with a cookie exchange.
    private static final int MAX_FLIGHTS = 24;

    /// The version both sides run.
    final DtlsVersion version;

    /// The role of the liar.
    final DtlsRole liarRole;

    /// The key type of every identity.
    final KeyFlavor flavor;

    /// The client's connection, whose lower transport discards everything.
    final DtlsConnection clientConnection;

    /// The server's connection, whose lower transport discards everything.
    final DtlsConnection serverConnection;

    /// The client.
    final ClientHandshake client;

    /// The server.
    final ServerHandshake server;

    /// The lie.
    private final Lie lie;

    /// The messages each side sent, in order, as the other side received them.
    private final Map<Handshake, List<HandshakeMessage>> sent = new IdentityHashMap<>();

    /// Creates a handshake: the liar presents what the lie picks, and the victim expects the honest identity of the
    /// liar's role unless the lie names another.
    ///
    /// @param version  the version both sides run
    /// @param liarRole the role of the liar
    /// @param lie      the lie
    /// @throws Exception if the setup fails
    LyingPeer(DtlsVersion version, DtlsRole liarRole, Lie lie) throws Exception {
        this(version, liarRole, KeyFlavor.EC, lie);
    }

    /// Creates a handshake whose identities all have the key type of `flavor`.
    ///
    /// @param version  the version both sides run
    /// @param liarRole the role of the liar
    /// @param flavor   the key type of every identity
    /// @param lie      the lie
    /// @throws Exception if the setup fails
    LyingPeer(DtlsVersion version, DtlsRole liarRole, KeyFlavor flavor, Lie lie) throws Exception {
        this.version = version;
        this.liarRole = liarRole;
        this.flavor = flavor;
        this.lie = lie;
        var liarCertificate = lie.liarCertificate(flavor, liarRole);
        var honestClient = flavor.honest(DtlsRole.CLIENT);
        var honestServer = flavor.honest(DtlsRole.SERVER);
        var clientCertificate = liarRole == DtlsRole.CLIENT ? liarCertificate : honestClient;
        var serverCertificate = liarRole == DtlsRole.SERVER ? liarCertificate : honestServer;
        var expected = lie.victimExpects(flavor, liarRole);
        var clientConfig = DtlsConfig.of(clientCertificate).withVersions(Set.of(version));
        var serverConfig = DtlsConfig.of(serverCertificate).withVersions(Set.of(version))
                .withCookieExchange(lie.cookieExchange());
        var victimSchemes = lie.victimSchemes(flavor, version);
        if (liarRole == DtlsRole.CLIENT) {
            clientConfig = flavor.liarSchemes == null ? clientConfig : clientConfig.withSignatureSchemes(flavor.liarSchemes);
            serverConfig = victimSchemes == null ? serverConfig : serverConfig.withSignatureSchemes(victimSchemes);
        } else {
            serverConfig = flavor.liarSchemes == null ? serverConfig : serverConfig.withSignatureSchemes(flavor.liarSchemes);
            clientConfig = victimSchemes == null ? clientConfig : clientConfig.withSignatureSchemes(victimSchemes);
        }
        clientConnection = new DtlsConnection(new Sink(), clientConfig);
        serverConnection = new DtlsConnection(new Sink(), serverConfig);
        client = new ClientHandshake(clientConnection, DtlsCertificateVerifier.fingerprints(
                liarRole == DtlsRole.CLIENT ? honestServer.fingerprints() : lie.victimFingerprints(flavor, expected)),
                true);
        server = new ServerHandshake(serverConnection, DtlsCertificateVerifier.fingerprints(
                liarRole == DtlsRole.SERVER ? honestClient.fingerprints() : lie.victimFingerprints(flavor, expected)),
                true);
        sent.put(client, new ArrayList<>());
        sent.put(server, new ArrayList<>());
    }

    /// {@return the honest identity of a role}
    ///
    /// @param role the role
    static DtlsCertificate honest(DtlsRole role) {
        return role == DtlsRole.CLIENT ? HONEST_CLIENT : HONEST_SERVER;
    }

    /// {@return a certificate holder that presents `certificate` but signs with `key`, which the public factory
    /// refuses to build}
    ///
    /// @param key         the signing key
    /// @param certificate the certificate presented
    static DtlsCertificate forged(PrivateKey key, X509Certificate certificate) {
        try {
            Constructor<DtlsCertificate> constructor =
                    DtlsCertificate.class.getDeclaredConstructor(PrivateKey.class, X509Certificate.class);
            constructor.setAccessible(true);
            return constructor.newInstance(key, certificate);
        } catch (ReflectiveOperationException exception) {
            throw new AssertionError("cannot build a forged certificate holder", exception);
        }
    }

    /// {@return the liar's handshake}
    Handshake liar() {
        return liarRole == DtlsRole.CLIENT ? client : server;
    }

    /// {@return the victim's handshake}
    Handshake victim() {
        return liarRole == DtlsRole.CLIENT ? server : client;
    }

    /// {@return the messages the victim sent, in order}
    List<HandshakeMessage> victimSent() {
        return List.copyOf(sent.get(victim()));
    }

    /// {@return the messages the liar sent, in order, as the victim received them}
    List<HandshakeMessage> liarSent() {
        return List.copyOf(sent.get(liar()));
    }

    /// {@return the IANA codes of the signature schemes the liar's `CertificateVerify` and `ServerKeyExchange`
    /// messages name, in order}
    List<Integer> liarSignatureSchemes() {
        var result = new ArrayList<Integer>();
        for (var message : liarSent()) {
            var body = message.body();
            var offset = switch (message.type()) {
                case HandshakeMessage.CERTIFICATE_VERIFY -> 0;
                // ECParameters: curve_type(1) named_curve(2), then ECPoint<1..2^8-1> (RFC 8422 section 5.4)
                case HandshakeMessage.SERVER_KEY_EXCHANGE -> body.length > 3 ? 4 + (body[3] & 0xFF) : -1;
                default -> -1;
            };
            if (offset >= 0 && offset + 2 <= body.length) {
                result.add(((body[offset] & 0xFF) << 8) | (body[offset + 1] & 0xFF));
            }
        }
        return result;
    }

    /// What a run ended with.
    ///
    /// @param victimFailure the failure the victim raised on a message of the liar, or `null`
    /// @param liarFailure   the failure the liar raised on a message of the victim, or `null`
    /// @param victimComplete whether the victim completed the handshake
    /// @param liarComplete   whether the liar completed the handshake
    /// @param flights        how many flights were delivered
    record Outcome(DtlsException victimFailure, DtlsException liarFailure, boolean victimComplete,
                   boolean liarComplete, int flights) {
        /// {@return the alert code the victim refused with, or `-1` when it refused nothing or named no alert}
        int victimAlert() {
            return victimFailure == null ? -1 : victimFailure.alert().map(DtlsAlert::code).orElse(-1);
        }

        @Override
        public String toString() {
            return "victimFailure=" + describe(victimFailure) + ", liarFailure=" + describe(liarFailure)
                    + ", victimComplete=" + victimComplete + ", liarComplete=" + liarComplete + ", flights=" + flights;
        }

        /// {@return a failure with its alert code and message}
        private static String describe(DtlsException failure) {
            return failure == null ? "none"
                    : failure.alert().map(alert -> alert.code() + " ").orElse("") + failure.getMessage();
        }
    }

    /// Runs the handshake.
    ///
    /// @return what it ended with
    /// @throws Exception if a step fails for a reason other than a refused message
    Outcome run() throws Exception {
        client.start();
        var last = new IdentityHashMap<DtlsConnection, Object>();
        DtlsException victimFailure = null;
        DtlsException liarFailure = null;
        var flights = 0;
        pump:
        while (flights < MAX_FLIGHTS) {
            var progressed = false;
            for (var from : List.of(client, server)) {
                var connection = from == client ? clientConnection : serverConnection;
                var flight = currentFlight(connection);
                if (flight == null || last.get(connection) == flight) {
                    continue;
                }
                last.put(connection, flight);
                var to = from == client ? server : client;
                var deliveries = deliveries(flight);
                if (from == liar()) {
                    var forger = new Forger(from, deliveries);
                    lie.rewrite(forger);
                    deliveries = forger.reseal();
                }
                flights++;
                progressed = true;
                for (var delivery : deliveries) {
                    sent.get(from).add(delivery.message);
                    try {
                        to.onMessage(delivery.message, delivery.epoch);
                    } catch (DtlsException failure) {
                        if (to == victim()) {
                            victimFailure = failure;
                        } else {
                            liarFailure = failure;
                        }
                        break pump;
                    }
                }
            }
            if (!progressed) {
                break;
            }
        }
        return new Outcome(victimFailure, liarFailure, victim().complete, liar().complete, flights);
    }

    /// {@return the handshake messages of the flight a connection sent last; empty when it has none}
    ///
    /// @param connection the connection
    /// @throws ReflectiveOperationException if the flight cannot be read
    static List<HandshakeMessage> flightMessages(DtlsConnection connection) throws ReflectiveOperationException {
        var flight = currentFlight(connection);
        if (flight == null) {
            return List.of();
        }
        return deliveries(flight).stream().map(delivery -> delivery.message).toList();
    }

    /// {@return the flight a connection sent last, or `null`}
    private static Object currentFlight(DtlsConnection connection) throws ReflectiveOperationException {
        Field field = DtlsConnection.class.getDeclaredField("flight");
        field.setAccessible(true);
        return field.get(connection);
    }

    /// {@return the handshake messages of a flight with their epochs; a `HelloVerifyRequest` is decoded back into its
    /// message, and records that carry no handshake message are left out}
    @SuppressWarnings("unchecked")
    private static List<Delivery> deliveries(Object flight) throws ReflectiveOperationException {
        Field items = flight.getClass().getDeclaredField("items");
        items.setAccessible(true);
        var result = new ArrayList<Delivery>();
        for (var item : (List<Outgoing>) items.get(flight)) {
            switch (item) {
                case Outgoing.Message message -> result.add(new Delivery(message.message(), message.epoch()));
                case Outgoing.HelloVerifyRequest request -> result.add(new Delivery(decode(request.payload()), 0));
                case Outgoing.Record ignored -> {
                }
            }
        }
        return result;
    }

    /// {@return a handshake message decoded from its unfragmented DTLS encoding (RFC 6347 section 4.2.2)}
    static HandshakeMessage decode(byte[] encoded) {
        var length = ((encoded[1] & 0xFF) << 16) | ((encoded[2] & 0xFF) << 8) | (encoded[3] & 0xFF);
        var sequence = ((encoded[4] & 0xFF) << 8) | (encoded[5] & 0xFF);
        var body = new byte[length];
        System.arraycopy(encoded, HandshakeMessage.DTLS_HEADER_LENGTH, body, 0, length);
        return new HandshakeMessage(encoded[0] & 0xFF, sequence, body);
    }

    /// {@return an accessible declared field}
    static Field field(Class<?> type, String name) throws NoSuchFieldException {
        var field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    /// {@return the live message list of a transcript}
    @SuppressWarnings("unchecked")
    static List<HandshakeMessage> messages(Transcript transcript) {
        try {
            Field field = Transcript.class.getDeclaredField("messages");
            field.setAccessible(true);
            return (List<HandshakeMessage>) field.get(transcript);
        } catch (ReflectiveOperationException exception) {
            throw new AssertionError("cannot read a transcript", exception);
        }
    }

    /// One message on its way, with the epoch it is delivered in.
    private static final class Delivery {
        /// The message as the liar built it.
        private final HandshakeMessage original;

        /// The epoch.
        private final long epoch;

        /// The message to deliver.
        private HandshakeMessage message;

        /// Whether the lie removed it.
        private boolean removed;

        /// What computes the message again over the transcript before it, or `null` to keep [#message].
        private Rewrite rewrite;

        /// Creates a delivery.
        private Delivery(HandshakeMessage message, long epoch) {
            this.original = message;
            this.message = message;
            this.epoch = epoch;
        }
    }

    /// A body computed over the liar's transcript as the victim will hold it just before the message.
    @FunctionalInterface
    interface Rewrite {
        /// {@return the new body}
        ///
        /// @param liar     the liar, whose transcript holds exactly the messages before this one
        /// @param original the body the liar built
        /// @throws Exception if the body cannot be built
        byte[] body(Handshake liar, byte[] original) throws Exception;
    }

    /// The fault hook on one flight of the liar.
    final class Forger {
        /// The liar.
        private final Handshake liar;

        /// The flight.
        private final List<Delivery> flight;

        /// Creates the hook on a flight.
        private Forger(Handshake liar, List<Delivery> flight) {
            this.liar = liar;
            this.flight = flight;
        }

        /// {@return the handshake this flight belongs to}
        LyingPeer peer() {
            return LyingPeer.this;
        }

        /// {@return the liar}
        Handshake liar() {
            return liar;
        }

        /// {@return the types of the flight's messages, in order}
        List<Integer> types() {
            return flight.stream().map(delivery -> delivery.original.type()).toList();
        }

        /// {@return whether the flight holds a message of `type`}
        ///
        /// @param type the handshake type
        boolean has(int type) {
            return types().contains(type);
        }

        /// {@return the body the liar built for the message of `type`}
        ///
        /// @param type the handshake type
        byte[] body(int type) {
            return find(type).original.body().clone();
        }

        /// Replaces the body of the message of `type` with one computed when the flight is sealed.
        ///
        /// @param type    the handshake type
        /// @param rewrite the body
        void rewrite(int type, Rewrite rewrite) {
            find(type).rewrite = rewrite;
        }

        /// Replaces the body of the message of `type`.
        ///
        /// @param type the handshake type
        /// @param body the body
        void replace(int type, byte[] body) {
            var copy = body.clone();
            rewrite(type, (ignored, original) -> copy);
        }

        /// Removes the message of `type` from the flight.
        ///
        /// @param type the handshake type
        void remove(int type) {
            find(type).removed = true;
        }

        /// {@return the delivery of the message of `type`}
        private Delivery find(int type) {
            for (var delivery : flight) {
                if (delivery.original.type() == type) {
                    return delivery;
                }
            }
            throw new AssertionError("the liar's flight holds no message " + type + ": " + types());
        }

        /// Applies the lie: walks the flight in order, rewrites what the lie rewrote, recomputes every
        /// `CertificateVerify` and `Finished` after a change, renumbers what follows a removed message, and puts the
        /// result into the liar's transcript.
        ///
        /// @return the messages to deliver
        private List<Delivery> reseal() throws Exception {
            var transcript = messages(liar.transcript);
            var changed = false;
            var shift = 0;
            var result = new ArrayList<Delivery>();
            for (var delivery : flight) {
                var index = indexOf(transcript, delivery.original);
                if (delivery.removed) {
                    if (index >= 0) {
                        transcript.remove(index);
                    }
                    shift++;
                    changed = true;
                    continue;
                }
                var rewrite = delivery.rewrite;
                if (rewrite == null && changed && index >= 0) {
                    rewrite = switch (delivery.original.type()) {
                        case HandshakeMessage.CERTIFICATE_VERIFY -> this::resign;
                        case HandshakeMessage.FINISHED -> this::refinish;
                        default -> null;
                    };
                }
                var body = delivery.original.body();
                if (rewrite != null) {
                    body = index >= 0 ? overPrefix(transcript, index, rewrite, body) : rewrite.body(liar, body);
                    changed = true;
                }
                var message = new HandshakeMessage(delivery.original.type(), delivery.original.messageSeq() - shift,
                        body);
                if (message.messageSeq() != delivery.original.messageSeq()) {
                    changed = true;
                }
                if (index >= 0) {
                    transcript.set(index, message);
                }
                delivery.message = message;
                result.add(delivery);
                if (changed && index >= 0 && message.type() == HandshakeMessage.CLIENT_KEY_EXCHANGE
                        && liar.extendedMasterSecret) {
                    rederiveMasterSecret(transcript, index, message);
                }
            }
            liar.sendSeq -= shift;
            return result;
        }

        /// Derives the DTLS 1.2 liar client's extended master secret again over the transcript as the victim holds
        /// it up to the `ClientKeyExchange` (RFC 7627 section 4), which covers the messages the lie changed.
        ///
        /// The ECDHE secret is agreed again from the victim server's ephemeral key and the client's public key, the
        /// same secret the liar agreed and wiped (RFC 8422 section 5.10).
        private void rederiveMasterSecret(List<HandshakeMessage> transcript, int index, HandshakeMessage exchange)
                throws Exception {
            var server = peer().server;
            var group = (DtlsNamedGroup) field(ServerHandshake.class, "group").get(server);
            var ephemeral = (java.security.KeyPair) field(ServerHandshake.class, "ephemeral").get(server);
            var point = new TlsReader(exchange.body()).vector8();
            var preMaster = group.agree(ephemeral, group.decode(point));
            overPrefix(transcript, index + 1, (handshake, ignored) -> {
                handshake.deriveKeys12(preMaster, true);
                return null;
            }, exchange.body());
        }

        /// {@return a body computed while the liar's transcript holds only the messages before `index`}
        private byte[] overPrefix(List<HandshakeMessage> transcript, int index, Rewrite rewrite, byte[] body)
                throws Exception {
            var saved = new ArrayList<>(transcript);
            transcript.subList(index, transcript.size()).clear();
            try {
                return rewrite.body(liar, body);
            } finally {
                transcript.clear();
                transcript.addAll(saved);
            }
        }

        /// {@return a `CertificateVerify` signed again, with its scheme and the liar's key, over the transcript before
        /// it}
        private byte[] resign(Handshake liar, byte[] original) throws Exception {
            var scheme = DtlsSignatureScheme.ofId(((original[0] & 0xFF) << 8) | (original[1] & 0xFF)).orElseThrow();
            return signed(liar, scheme, certificateVerifyContent(liar));
        }

        /// {@return a `Finished` computed again over the transcript before it}
        private byte[] refinish(Handshake liar, byte[] original) {
            return finished(liar, liar.role());
        }
    }

    /// {@return what a `CertificateVerify` of the liar signs over its current transcript: the whole transcript in DTLS
    /// 1.2 (RFC 5246 section 7.4.8), the 1.3 content of RFC 8446 section 4.4.3}
    ///
    /// @param liar the liar
    static byte[] certificateVerifyContent(Handshake liar) {
        return liar.version == DtlsVersion.DTLS_1_3
                ? liar.certificateVerifyContent13(liar.role() == DtlsRole.SERVER)
                : liar.transcript.bytes(liar.version);
    }

    /// {@return the body of a `CertificateVerify` or the signed part of a `ServerKeyExchange`: `scheme` and the
    /// signature of `content` under the liar's key}
    ///
    /// @param liar    the liar
    /// @param scheme  the scheme
    /// @param content what is signed
    /// @throws DtlsException if signing fails
    static byte[] signed(Handshake liar, DtlsSignatureScheme scheme, byte[] content) throws DtlsException {
        return new TlsWriter(256).u16(scheme.id()).vector16(scheme.sign(liar.localCertificate.privateKey(), content))
                .toByteArray();
    }

    /// {@return the `Finished` value the side of role `as` sends over the liar's current transcript}
    ///
    /// @param liar the liar, whose secrets compute it
    /// @param as   the role whose `Finished` it is
    static byte[] finished(Handshake liar, DtlsRole as) {
        if (liar.version == DtlsVersion.DTLS_1_3) {
            return liar.finished13(as == DtlsRole.CLIENT ? liar.clientHandshakeSecret : liar.serverHandshakeSecret);
        }
        return liar.finished12(as == DtlsRole.CLIENT ? "client finished" : "server finished");
    }

    /// {@return the index of `message` in `transcript` by identity, or `-1`}
    private static int indexOf(List<HandshakeMessage> transcript, HandshakeMessage message) {
        for (var index = 0; index < transcript.size(); index++) {
            if (transcript.get(index) == message) {
                return index;
            }
        }
        return -1;
    }

    /// The lie of one liar.
    interface Lie {
        /// {@return the certificate the liar presents and signs with; by default the honest identity of its role}
        ///
        /// @param flavor the key type of the run
        /// @param role   the liar's role
        default DtlsCertificate liarCertificate(KeyFlavor flavor, DtlsRole role) {
            return flavor.honest(role);
        }

        /// {@return the certificate the victim expects the liar to present; by default the honest identity of the
        /// liar's role}
        ///
        /// @param flavor the key type of the run
        /// @param role   the liar's role
        default DtlsCertificate victimExpects(KeyFlavor flavor, DtlsRole role) {
            return flavor.honest(role);
        }

        /// {@return the fingerprints the victim was signalled for the liar; by default those of the certificate it
        /// expects}
        ///
        /// @param flavor   the key type of the run
        /// @param expected the certificate the victim expects the liar to present
        default List<DtlsFingerprint> victimFingerprints(KeyFlavor flavor, DtlsCertificate expected) {
            return expected.fingerprints();
        }

        /// {@return the signature schemes the victim offers and accepts, or `null` for the default (every one)}
        ///
        /// @param flavor  the key type of the run
        /// @param version the version of the run
        default List<DtlsSignatureScheme> victimSchemes(KeyFlavor flavor, DtlsVersion version) {
            return null;
        }

        /// {@return whether the server exchanges cookies}
        default boolean cookieExchange() {
            return false;
        }

        /// Rewrites one flight of the liar; by default it leaves it as it is.
        ///
        /// @param forger the hook on the flight
        /// @throws Exception if the rewrite fails
        default void rewrite(LyingPeer.Forger forger) throws Exception {
        }
    }

    /// A lower transport that discards what it is given.
    static final class Sink implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) {
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }
}
