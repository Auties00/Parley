package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzRun;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/// Drives a whole handshake between a Parley client and a Parley server message by message, without the record
/// layer, and hands one handshake message of it to a fuzz input on its way.
///
/// The input does not replace the message outright: its first byte chooses the mode. In edit mode (even) the rest is
/// a list of edits applied to the genuine message of this handshake, so that an input without edits is the genuine
/// handshake, which must complete, and an input with edits is a peer that lies about one message. In raw mode (odd)
/// the rest replaces the message body.
///
/// An input must reproduce in any JVM, the one that fuzzed it and the replay alike, so an edit's offset names the
/// same byte of the genuine message wherever it runs: the certificates are fixed (resources under `fuzz-identities`,
/// so every certificate message has the same bytes), and an offset is clamped to the message's length rather than
/// taken modulo it, so a message whose length varies (a DER-encoded ECDSA signature takes 70 to 72 bytes) moves no
/// edit that lies before the varying part. What is still new in every handshake, the random values, the ephemeral
/// keys and the signatures over them, has the same length each time; an edit inside one of them changes other bytes
/// in another run, with the same effect on the handshake (a value the peer cannot check, or a signature that no
/// longer verifies).
///
/// The handshake runs on a [DeterministicScheduler], so no timer thread starts, and both connections are closed at
/// the end.
final class DtlsFuzzHandshake {
    /// The certificates of both sides, the same in every JVM: a handshake verifies the peer by these fingerprints.
    static final DtlsCertificate CLIENT_CERTIFICATE = fixed("client");
    static final DtlsCertificate SERVER_CERTIFICATE = fixed("server");

    /// The most edits one input applies.
    private static final int MAX_EDITS = 16;

    /// The most flights the drive delivers: a DTLS 1.2 handshake with a cookie exchange takes six.
    private static final int MAX_FLIGHTS = 12;

    /// Which side sends the message the input changes.
    enum Sender {
        CLIENT, SERVER
    }

    private DtlsFuzzHandshake() {
        throw new AssertionError("DtlsFuzzHandshake cannot be instantiated");
    }

    /// {@return the ECDSA P-256 identity `name` kept under `fuzz-identities`: a PKCS #8 key and its self-signed
    /// certificate, made once by this library's own generator and committed}
    private static DtlsCertificate fixed(String name) {
        try (var key = DtlsFuzzHandshake.class.getResourceAsStream("fuzz-identities/" + name + "-key.der");
             var certificate = DtlsFuzzHandshake.class.getResourceAsStream("fuzz-identities/" + name
                     + "-certificate.der")) {
            var privateKey = java.security.KeyFactory.getInstance("EC").generatePrivate(
                    new java.security.spec.PKCS8EncodedKeySpec(key.readAllBytes()));
            var x509 = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(certificate);
            var constructor = DtlsCertificate.class.getDeclaredConstructor(java.security.PrivateKey.class,
                    java.security.cert.X509Certificate.class);
            constructor.setAccessible(true);
            return constructor.newInstance(privateKey, x509);
        } catch (Exception exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    /// Runs one handshake with the first message of `type` that `sender` sends changed by `data`.
    ///
    /// The handshake must complete for an input without edits, and must not complete when the changed message
    /// differs from the genuine one and enters the transcript: both sides' `Finished` messages cover every message
    /// of the transcript as each side received it (RFC 5246 section 7.4.9, RFC 8446 section 4.4.4), so a peer cannot
    /// change one without the other side noticing.
    ///
    /// @param run          the run of the target
    /// @param kind         the output kind of a completed handshake
    /// @param version      the only version both sides offer
    /// @param sender       the side that sends the message
    /// @param type         the handshake type of the message
    /// @param cookies      whether the server asks for a cookie, which it does through a `HelloVerifyRequest`
    /// @param inTranscript whether the message enters the transcript
    /// @param data         the fuzz input
    static void run(FuzzRun run, String kind, DtlsVersion version, Sender sender, int type, boolean cookies,
                    boolean inTranscript, byte[] data) throws Exception {
        run(run, kind, version, sender, type, 1, cookies, inTranscript, data);
    }

    /// Runs one handshake with the `occurrence`-th message of `type` that `sender` sends changed by `data`: the
    /// second `ClientHello`, which carries the cookie, for example.
    ///
    /// @param occurrence which message of `type` to change, from 1
    static void run(FuzzRun run, String kind, DtlsVersion version, Sender sender, int type, int occurrence,
                    boolean cookies, boolean inTranscript, byte[] data) throws Exception {
        var scheduler = DeterministicScheduler.startingAt(0);
        var clientConnection = new DtlsConnection(new Sink(), DtlsConfig.of(CLIENT_CERTIFICATE)
                .withVersions(Set.of(version)).withScheduler(scheduler));
        var serverConnection = new DtlsConnection(new Sink(), DtlsConfig.of(SERVER_CERTIFICATE)
                .withVersions(Set.of(version)).withCookieExchange(cookies).withScheduler(scheduler));
        try {
            var client = new ClientHandshake(clientConnection,
                    DtlsCertificateVerifier.fingerprints(SERVER_CERTIFICATE.fingerprints()), true);
            var server = new ServerHandshake(serverConnection,
                    DtlsCertificateVerifier.fingerprints(CLIENT_CERTIFICATE.fingerprints()), true);
            var changed = new boolean[]{false, false};
            var seen = new int[]{occurrence};
            var edits = FuzzBytes.of(data);
            var raw = edits.u8() % 2 == 1;
            var replacement = raw ? edits.rest() : null;
            var completed = run.step("handshake", DtlsException.class, () -> {
                client.start();
                Object lastClient = null;
                Object lastServer = null;
                for (var flights = 0; flights < MAX_FLIGHTS && !(client.complete && server.complete); flights++) {
                    var clientFlight = flightObject(clientConnection);
                    if (clientFlight != null && clientFlight != lastClient) {
                        lastClient = clientFlight;
                        deliver(items(clientFlight), server, sender == Sender.CLIENT, type, seen, changed, edits,
                                replacement);
                        continue;
                    }
                    var serverFlight = flightObject(serverConnection);
                    if (serverFlight != null && serverFlight != lastServer) {
                        lastServer = serverFlight;
                        deliver(items(serverFlight), client, sender == Sender.SERVER, type, seen, changed, edits,
                                replacement);
                        continue;
                    }
                    break;
                }
            });
            run.require(changed[0], () -> "the handshake sent no message " + occurrence + " of type " + type
                    + " from the " + sender);
            var complete = client.complete && server.complete;
            if (completed && complete) {
                run.require(!inTranscript || !changed[1], () -> "the handshake completed though the " + sender
                        + "'s message of type " + type + " was changed: both Finished messages cover the transcript"
                        + " (RFC 5246 section 7.4.9, RFC 8446 section 4.4.4)");
                run.output(kind);
            } else if (completed) {
                run.reject("handshake: stopped without completing");
            }
        } finally {
            clientConnection.close();
            serverConnection.close();
        }
    }

    /// Delivers the messages of one flight to a handshake, the message of `type` that counts `seen` down to zero
    /// changed when `mine`.
    ///
    /// @param seen    the messages of `type` still to pass before the one to change, that one included
    /// @param changed holds whether the message was seen, then whether its body differs from the genuine one
    private static void deliver(List<Object> items, Handshake receiver, boolean mine, int type, int[] seen,
                                boolean[] changed, FuzzBytes edits, byte[] replacement) throws Exception {
        for (var item : items) {
            HandshakeMessage message;
            long epoch;
            switch (item) {
                case Outgoing.Message outgoing -> {
                    message = outgoing.message();
                    epoch = outgoing.epoch();
                }
                case Outgoing.HelloVerifyRequest request -> {
                    var payload = request.payload();
                    message = new HandshakeMessage(payload[0] & 0xFF, (payload[4] & 0xFF) << 8 | payload[5] & 0xFF,
                            Arrays.copyOfRange(payload, HandshakeMessage.DTLS_HEADER_LENGTH, payload.length));
                    epoch = 0;
                }
                default -> {
                    continue;
                }
            }
            if (mine && message.type() == type && !changed[0] && --seen[0] == 0) {
                changed[0] = true;
                var body = replacement != null ? replacement : edit(message.body(), edits);
                changed[1] = !Arrays.equals(body, message.body());
                message = new HandshakeMessage(message.type(), message.messageSeq(), body);
            }
            receiver.onMessage(message, epoch);
        }
    }

    /// {@return `body` changed by the edits the input lists: each an operation byte, a two-byte offset, a length
    /// byte, and for an overwrite or an insertion the bytes}
    static byte[] edit(byte[] body, FuzzBytes edits) {
        var current = body.clone();
        for (var i = 0; i < MAX_EDITS; i++) {
            var operation = edits.u8();
            if (operation == 0) {
                break;
            }
            var offset = Math.min(edits.u16(), current.length);
            var length = edits.u8();
            var out = new ByteArrayOutputStream();
            switch (operation % 4) {
                case 0 -> {
                    out.write(current, 0, offset);
                    for (var j = 0; j < length; j++) {
                        out.write(edits.u8());
                    }
                    var after = Math.min(current.length, offset + length);
                    out.write(current, after, current.length - after);
                }
                case 1 -> {
                    out.write(current, 0, offset);
                    for (var j = 0; j < length; j++) {
                        out.write(edits.u8());
                    }
                    out.write(current, offset, current.length - offset);
                }
                case 2 -> {
                    out.write(current, 0, offset);
                    var after = Math.min(current.length, offset + length);
                    out.write(current, after, current.length - after);
                }
                default -> out.write(current, 0, offset);
            }
            current = out.toByteArray();
        }
        return current;
    }

    /// {@return the flight a connection sent last, compared by identity to tell a new flight from the last one}
    private static Object flightObject(DtlsConnection connection) throws ReflectiveOperationException {
        Field field = DtlsConnection.class.getDeclaredField("flight");
        field.setAccessible(true);
        return field.get(connection);
    }

    /// {@return the items of a flight}
    @SuppressWarnings("unchecked")
    private static List<Object> items(Object flight) throws ReflectiveOperationException {
        Field items = flight.getClass().getDeclaredField("items");
        items.setAccessible(true);
        return new ArrayList<>((List<Object>) items.get(flight));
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
