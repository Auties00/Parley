package com.github.auties00.parley.dtls;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The lies of [LyingPeerTest] that need no rewrite of a protected message, told end to end: two transports of this
/// library over an in-memory link, the liar's datagrams changed on their way where the lie needs it, and the verdict
/// read on the wire.
///
/// A liar that signs with a key other than its certificate's must be refused with `decrypt_error`, on the wire: in
/// DTLS 1.2 the alert is a plaintext record the test decodes by the RFC 6347 record layout; in DTLS 1.3 it is
/// encrypted, and the liar, which holds the keys, must report it as the peer's alert. A DTLS 1.3 liar client completes
/// before the server judged it (RFC 8446 section 4.4.4 lets a client send data after its `Finished`), so it sends
/// application data, which the victim must never deliver. A client that answers the server's cookie with one changed
/// on the wire, or with the cookie in a hello of another random, must get only `HelloVerifyRequest`s in DTLS 1.2 (RFC
/// 6347 section 4.2.1) and `illegal_parameter` in DTLS 1.3 (RFC 9147 section 5.1). Accounted by [CaseLedger]
/// (`target/harness/dtls-lying-peer-wire.tsv`).
@Tag("harness")
@DisplayName("A lying DTLS peer on the wire")
class LyingPeerWireTest {
    /// The account of the cases.
    private static final CaseLedger LEDGER = new CaseLedger("dtls-lying-peer-wire");

    /// The time the victim's handshake may take: a refusal of an unprotected message becomes the failure only then.
    private static final Duration VICTIM_TIMEOUT = Duration.ofSeconds(3);

    /// The time the liar's handshake may take, longer than the victim's so that the victim's alert reaches it.
    private static final Duration LIAR_TIMEOUT = Duration.ofSeconds(8);

    /// The longest wait for an alert to reach the liar once the victim refused it.
    private static final Duration ALERT_WAIT = Duration.ofSeconds(5);

    /// How many times each case runs, from the `parley.harness.repeat` property; repetitions hunt races.
    private static final int REPEAT = Math.max(1, Integer.getInteger("parley.harness.repeat", 1));

    /// The `handshake` content type (RFC 6347 section 4.1).
    private static final int HANDSHAKE = 22;

    /// The `alert` content type (RFC 6347 section 4.1).
    private static final int ALERT = 21;

    /// The `fatal` alert level (RFC 5246 section 7.2).
    private static final int FATAL = 2;

    /// The length of a DTLSPlaintext record header (RFC 6347 section 4.1, RFC 9147 section 4).
    private static final int RECORD_HEADER = 13;

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// A plaintext record decoded from a datagram.
    ///
    /// @param type    the content type
    /// @param epoch   the epoch
    /// @param offset  where its fragment starts in the datagram
    /// @param length  the fragment's length
    record PlainRecord(int type, int epoch, int offset, int length) {
    }

    /// {@return the DTLSPlaintext records at the start of a datagram, up to the first one with a DTLS 1.3 unified
    /// header (RFC 9147 section 4), whose content type is encrypted}
    static List<PlainRecord> records(byte[] datagram) {
        var records = new ArrayList<PlainRecord>();
        var offset = 0;
        while (offset + RECORD_HEADER <= datagram.length) {
            var type = datagram[offset] & 0xFF;
            if (type < 20 || type > 25) {
                break;
            }
            var epoch = ((datagram[offset + 3] & 0xFF) << 8) | (datagram[offset + 4] & 0xFF);
            var length = ((datagram[offset + 11] & 0xFF) << 8) | (datagram[offset + 12] & 0xFF);
            if (offset + RECORD_HEADER + length > datagram.length) {
                break;
            }
            records.add(new PlainRecord(type, epoch, offset + RECORD_HEADER, length));
            offset += RECORD_HEADER + length;
        }
        return records;
    }

    /// {@return the descriptions of the fatal plaintext alerts among `datagrams`}
    static List<Integer> plaintextFatalAlerts(List<byte[]> datagrams) {
        var alerts = new ArrayList<Integer>();
        for (var datagram : datagrams) {
            for (var record : records(datagram)) {
                if (record.type() == ALERT && record.length() == 2 && (datagram[record.offset()] & 0xFF) == FATAL) {
                    alerts.add(datagram[record.offset() + 1] & 0xFF);
                }
            }
        }
        return alerts;
    }

    /// The `random` of a `HelloRetryRequest`, the SHA-256 of "HelloRetryRequest" (RFC 8446 section 4.1.3).
    private static final byte[] HELLO_RETRY_REQUEST_RANDOM = java.util.HexFormat.of()
            .parseHex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

    /// The `HelloRetryRequest` of DTLS 1.3, named apart from the `server_hello` type it shares (RFC 8446 section 4.1.4).
    static final int HELLO_RETRY_REQUEST = -2;

    /// {@return the handshake types of the plaintext handshake fragments among `datagrams`, a `ServerHello` that is a
    /// `HelloRetryRequest` given as [#HELLO_RETRY_REQUEST]}
    static List<Integer> plaintextHandshakeTypes(List<byte[]> datagrams) {
        var types = new ArrayList<Integer>();
        for (var datagram : datagrams) {
            for (var record : records(datagram)) {
                if (record.type() == HANDSHAKE && record.epoch() == 0 && record.length() > 0) {
                    var type = datagram[record.offset()] & 0xFF;
                    // handshake header(12), then legacy_version(2) and random(32)
                    var random = record.offset() + 12 + 2;
                    if (type == 2 && record.length() >= 12 + 2 + 32 && java.util.Arrays.equals(datagram, random,
                            random + 32, HELLO_RETRY_REQUEST_RANDOM, 0, 32)) {
                        type = HELLO_RETRY_REQUEST;
                    }
                    types.add(type);
                }
            }
        }
        return types;
    }

    /// A lower transport that hands every datagram through a rewrite on its way to the link.
    private static final class Tampering implements DatagramTransport {
        /// The link endpoint.
        private final MemoryLink.Endpoint endpoint;

        /// The rewrite.
        private final UnaryOperator<byte[]> rewrite;

        /// Creates the transport.
        private Tampering(MemoryLink.Endpoint endpoint, UnaryOperator<byte[]> rewrite) {
            this.endpoint = endpoint;
            this.rewrite = rewrite;
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            var bytes = new byte[datagram.remaining()];
            datagram.duplicate().get(bytes);
            endpoint.send(ByteBuffer.wrap(rewrite.apply(bytes)));
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            endpoint.setReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return endpoint.maxDatagramSize();
        }

        @Override
        public void close() {
        }
    }

    /// {@return a rewrite that changes every unfragmented plaintext `ClientHello` that carries a cookie, in place}
    ///
    /// @param version    the version, which places the cookie
    /// @param change     the change of the hello's body, which keeps its length
    /// @param firstOnly  whether to change only the hellos that carry the first cookie seen: a hello whose random is
    ///                   changed earns a cookie for the changed random, which the client then rightly echoes
    static UnaryOperator<byte[]> cookieRewrite(DtlsVersion version, UnaryOperator<byte[]> change, boolean firstOnly) {
        var first = new AtomicReference<byte[]>();
        return datagram -> {
            var out = datagram.clone();
            for (var record : records(datagram)) {
                // msg_type(1) length(3) message_seq(2) fragment_offset(3) fragment_length(3) (RFC 6347 section 4.2.2)
                var at = record.offset();
                if (record.type() != HANDSHAKE || record.epoch() != 0 || record.length() < 12
                        || (datagram[at] & 0xFF) != 1) {
                    continue;
                }
                var length = u24(datagram, at + 1);
                if (u24(datagram, at + 6) != 0 || u24(datagram, at + 9) != length || 12 + length > record.length()) {
                    continue;
                }
                var body = java.util.Arrays.copyOfRange(datagram, at + 12, at + 12 + length);
                var cookie = version == DtlsVersion.DTLS_1_3 ? ClientHelloBodies.cookie13(body)
                        : ClientHelloBodies.cookie12(body);
                if (cookie == null || cookie.length == 0) {
                    continue;
                }
                first.compareAndSet(null, cookie);
                if (firstOnly && !java.util.Arrays.equals(first.get(), cookie)) {
                    continue;
                }
                var changed = change.apply(body);
                assertEquals(body.length, changed.length, "the change keeps the hello's length");
                System.arraycopy(changed, 0, out, at + 12, length);
            }
            return out;
        };
    }

    /// {@return the unsigned 24-bit big-endian value at `offset`}
    private static int u24(byte[] bytes, int offset) {
        return ((bytes[offset] & 0xFF) << 16) | ((bytes[offset + 1] & 0xFF) << 8) | (bytes[offset + 2] & 0xFF);
    }

    /// {@return the version's name in a case identifier}
    private static String name(DtlsVersion version) {
        return version == DtlsVersion.DTLS_1_3 ? "dtls1.3" : "dtls1.2";
    }

    @TestFactory
    @DisplayName("a liar that signs with a key other than its certificate's is refused with decrypt_error on the wire")
    Stream<DynamicTest> wrongSigningKey() {
        var tests = new ArrayList<DynamicTest>();
        for (var version : List.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3)) {
            for (var liarRole : DtlsRole.values()) {
                for (var repetition = 0; repetition < REPEAT; repetition++) {
                    var id = "wrong-signing-key/" + name(version) + "/liar-" + liarRole.name().toLowerCase(Locale.ROOT)
                            + (REPEAT == 1 ? "" : "#" + repetition);
                    tests.add(LEDGER.test(id, () -> wrongSigningKey(version, liarRole)));
                }
            }
        }
        return tests.stream();
    }

    /// Runs one wrong-key case.
    private static void wrongSigningKey(DtlsVersion version, DtlsRole liarRole) throws Exception {
        var victimRole = liarRole == DtlsRole.CLIENT ? DtlsRole.SERVER : DtlsRole.CLIENT;
        try (var link = new MemoryLink()) {
            var liarCertificate = LyingPeer.forged(LyingPeer.ATTACKER_KEY, LyingPeer.honest(liarRole).certificate());
            var victim = DtlsTransport.over(link.left, DtlsConfig.of(LyingPeer.honest(victimRole))
                    .withVersions(Set.of(version)));
            var liar = DtlsTransport.over(link.right, DtlsConfig.of(liarCertificate).withVersions(Set.of(version)));
            var delivered = new LinkedBlockingQueue<ByteBuffer>();
            victim.applicationData().setReceiver((packet, arrival) -> delivered.add(packet));
            var liarResult = new AtomicReference<Object>();
            var liarThread = Thread.ofVirtual().start(() -> {
                try {
                    liarResult.set(liar.handshake(liarRole, LyingPeer.honest(victimRole).fingerprints(), LIAR_TIMEOUT));
                    for (var index = 0; index < 5; index++) {
                        liar.applicationData().send(ByteBuffer.wrap(("forged " + index).getBytes()));
                    }
                } catch (Throwable throwable) {
                    liarResult.compareAndSet(null, throwable);
                }
            });
            DtlsException refusal = null;
            try {
                victim.handshake(victimRole, LyingPeer.honest(liarRole).fingerprints(), VICTIM_TIMEOUT);
            } catch (DtlsException exception) {
                refusal = exception;
            }
            assertTrue(refusal != null, "the victim completed the handshake with the liar");
            assertEquals(51, refusal.alert().map(DtlsAlert::code).orElse(-1),
                    "the victim refuses with decrypt_error: " + refusal.getMessage());
            assertFalse(refusal.isRemote(), "the victim sent the alert, not the liar");
            assertEquals(DtlsState.FAILED, victim.state());
            if (version == DtlsVersion.DTLS_1_2) {
                assertTrue(plaintextFatalAlerts(link.left.sent).contains(51),
                        "a fatal decrypt_error record on the wire, got " + plaintextFatalAlerts(link.left.sent));
            } else {
                // the alert crosses the link on its delivery thread after the victim threw
                var deadline = System.nanoTime() + ALERT_WAIT.toNanos();
                while (liar.failure().isEmpty() && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                var failure = liar.failure();
                assertTrue(failure.isPresent() && failure.get().isRemote()
                                && failure.get().alert().map(DtlsAlert::code).orElse(-1) == 51,
                        "the liar reads the victim's encrypted decrypt_error, got " + failure + " / " + liarResult.get());
            }
            assertNull(delivered.poll(300, TimeUnit.MILLISECONDS), "the victim delivered the liar's data");
            victim.close();
            liar.close();
            liarThread.join(LIAR_TIMEOUT.plusSeconds(5).toMillis());
        }
    }

    @TestFactory
    @DisplayName("a client that answers the cookie with another one is never accepted on the wire")
    Stream<DynamicTest> cookies() {
        var tests = new ArrayList<DynamicTest>();
        for (var version : List.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3)) {
            UnaryOperator<byte[]> changeCookie = body -> {
                var cookie = version == DtlsVersion.DTLS_1_3 ? ClientHelloBodies.cookie13(body)
                        : ClientHelloBodies.cookie12(body);
                cookie[cookie.length - 1] ^= 1;
                return version == DtlsVersion.DTLS_1_3 ? ClientHelloBodies.withCookie13(body, cookie)
                        : ClientHelloBodies.withCookie12(body, cookie);
            };
            tests.add(LEDGER.test("cookie-changed/" + name(version), () -> cookie(version,
                    cookieRewrite(version, changeCookie, false))));
            tests.add(LEDGER.test("cookie-for-another-random/" + name(version), () -> cookie(version,
                    cookieRewrite(version, ClientHelloBodies::withOtherRandom, true))));
        }
        return tests.stream();
    }

    /// Runs one cookie case.
    private static void cookie(DtlsVersion version, UnaryOperator<byte[]> rewrite) throws Exception {
        try (var link = new MemoryLink()) {
            var victim = DtlsTransport.over(link.left, DtlsConfig.of(LyingPeer.HONEST_SERVER)
                    .withVersions(Set.of(version)).withCookieExchange(true));
            var liar = DtlsTransport.over(new Tampering(link.right, rewrite),
                    DtlsConfig.of(LyingPeer.HONEST_CLIENT).withVersions(Set.of(version)));
            var liarThread = Thread.ofVirtual().start(() -> {
                try {
                    liar.handshake(DtlsRole.CLIENT, LyingPeer.HONEST_SERVER.fingerprints(), LIAR_TIMEOUT);
                } catch (Throwable ignored) {
                    // the liar's own outcome is not under test
                }
            });
            DtlsException refusal = null;
            try {
                victim.handshake(DtlsRole.SERVER, LyingPeer.HONEST_CLIENT.fingerprints(), VICTIM_TIMEOUT);
            } catch (DtlsException exception) {
                refusal = exception;
            }
            liar.close();
            liarThread.join(LIAR_TIMEOUT.plusSeconds(5).toMillis());
            assertTrue(refusal != null, "the victim completed the handshake with the liar");
            assertNotEquals(DtlsState.CONNECTED, victim.state());
            var types = plaintextHandshakeTypes(link.left.sent);
            assertFalse(types.contains(2), "the server sent a ServerHello to a hello with a wrong cookie: " + types);
            if (version == DtlsVersion.DTLS_1_2) {
                assertTrue(!types.isEmpty() && types.stream().allMatch(type -> type == 3),
                        "the DTLS 1.2 server answers every hello with a HelloVerifyRequest (RFC 6347 section 4.2.1): "
                                + types);
            } else {
                assertEquals(47, refusal.alert().map(DtlsAlert::code).orElse(-1),
                        "illegal_parameter (RFC 9147 section 5.1): " + refusal.getMessage());
                assertTrue(plaintextFatalAlerts(link.left.sent).contains(47),
                        "a fatal illegal_parameter record on the wire, got " + plaintextFatalAlerts(link.left.sent));
                assertTrue(!types.isEmpty() && types.stream().allMatch(type -> type == HELLO_RETRY_REQUEST),
                        "the DTLS 1.3 server sent only HelloRetryRequests before refusing: " + types);
            }
            victim.close();
        }
    }
}
