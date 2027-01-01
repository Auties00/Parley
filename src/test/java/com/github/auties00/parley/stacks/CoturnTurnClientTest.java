package com.github.auties00.parley.stacks;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.turn.TurnAllocationOptions;
import com.github.auties00.parley.turn.TurnClient;
import com.github.auties00.parley.turn.TurnCredentials;
import com.github.auties00.parley.turn.TurnException;
import com.github.auties00.parley.turn.TurnServer;
import com.github.auties00.parley.turn.TurnTransport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Parley's TURN client against coturn over UDP, TCP and TLS: allocation, the granted lifetime, relaying through Send
/// indications and channels, permissions, the stale nonce, wrong credentials, the zero-lifetime refresh that deletes
/// an allocation, the TLS server name and the refreshes that keep an allocation, a permission and a channel alive
/// past every lifetime.
///
/// The judges are coturn and the RFCs: what coturn relays, refuses and counts (its quota of one allocation per user
/// proves a deletion), what it said on the wire (read by [StunReading], not Parley's codec, through a [UdpTap]), and
/// the lifetime rule of RFC 8656 section 7.2 applied to coturn's configuration ([Coturn]).
@Tag("stacks")
@DisplayName("TURN client against coturn")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class CoturnTurnClientTest {
    /// How long one TURN transaction may take; coturn answers on the loopback interface within milliseconds.
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The default allocation lifetime of RFC 8656 section 7.2 (10 minutes), which coturn grants without a
    /// `LIFETIME` and for any request below it.
    private static final long DEFAULT_LIFETIME = 600;

    /// The permission lifetime of RFC 8656 section 9: 300 seconds.
    private static final long PERMISSION_LIFETIME = 300;

    /// The channel binding lifetime of RFC 8656 section 12: 10 minutes.
    private static final long CHANNEL_LIFETIME = 600;

    /// How long a datagram that must not arrive is waited for.
    private static final Duration SILENCE = Duration.ofSeconds(1);

    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    private final CaseLedger ledger = new CaseLedger("stacks-coturn");
    private final Comparisons comparisons = new Comparisons("coturn");
    private Coturn shared;

    @TestFactory
    Stream<DynamicTest> cases() {
        var cases = new ArrayList<DynamicTest>();
        for (var transport : TurnTransport.values()) {
            cases.add(test("allocate/" + name(transport), id -> allocate(id, transport)));
            cases.add(test("relay/" + name(transport) + "/indication", id -> relay(id, transport, false)));
            cases.add(test("relay/" + name(transport) + "/channel", id -> relay(id, transport, true)));
            cases.add(test("wrong-password/" + name(transport), id -> wrongPassword(id, transport)));
        }
        for (var requested : List.of(3000L, 1000L, 120L)) {
            cases.add(test("lifetime/requested-" + requested, id -> lifetime(id, requested)));
        }
        cases.add(test("wire/udp", this::wire));
        cases.add(test("permission/udp", this::permission));
        cases.add(test("stale-nonce/udp", this::staleNonce));
        cases.add(test("zero-lifetime/udp", this::zeroLifetime));
        cases.add(test("tls/name-mismatch", this::tlsNameMismatch));
        cases.add(test("keepalive/udp", this::keepalive));
        return cases.stream();
    }

    @AfterAll
    void account() {
        if (shared != null) {
            shared.close();
        }
        comparisons.write();
        var ran = ledger.count(CaseLedger.Verdict.PASSED) + ledger.count(CaseLedger.Verdict.FAILED)
                + ledger.count(CaseLedger.Verdict.FLAKY);
        if (Stack.required() || ran > 0) {
            ledger.verify();
        }
    }

    @FunctionalInterface
    interface Body {
        void run(String id) throws Exception;
    }

    private DynamicTest test(String id, Body body) {
        return ledger.test(id, () -> body.run(id));
    }

    private static String name(TurnTransport transport) {
        return transport.name().toLowerCase(Locale.ROOT);
    }

    /// {@return the server most cases share, started on first use}
    private synchronized Coturn server() throws Exception {
        if (shared == null) {
            shared = Coturn.start(Coturn.Options.of("shared", LOOPBACK));
        }
        return shared;
    }

    /// {@return a client of `coturn` over `transport`, with the server's own credentials or `password`}
    private static TurnClient connect(Coturn coturn, TurnTransport transport, String password) throws IOException {
        var credentials = new TurnCredentials(Coturn.USER, password);
        return switch (transport) {
            case UDP -> TurnClient.connect(new TurnServer(coturn.address().getHostAddress(), coturn.port(),
                    TurnTransport.UDP), credentials, TIMEOUT);
            case TCP -> TurnClient.connect(new TurnServer(coturn.address().getHostAddress(), coturn.port(),
                    TurnTransport.TCP), credentials, TIMEOUT);
            case TLS -> TurnClient.connect(new TurnServer("localhost", coturn.tlsPort(), TurnTransport.TLS),
                    credentials, NetworkStack.system(Thread.ofVirtual().name("stacks-tls-", 0).factory(),
                            coturn.clientContext()), MonotonicClock.system(), TIMEOUT);
        };
    }

    /// {@return a UDP client of `coturn` that reaches it through `tap`}
    private static TurnClient connectThrough(UdpTap tap, String password) throws IOException {
        return TurnClient.connect(new TurnServer(tap.address().getAddress().getHostAddress(), tap.address().getPort(),
                TurnTransport.UDP), new TurnCredentials(Coturn.USER, password), TIMEOUT);
    }

    /// A relayed datagram the client received.
    ///
    /// @param peer the peer as coturn reported it
    /// @param data the bytes
    record Relayed(InetSocketAddress peer, byte[] data) {
    }

    /// {@return the allocation options that put every relayed datagram on `queue`}
    private static TurnAllocationOptions receiving(LinkedBlockingQueue<Relayed> queue) {
        return TurnAllocationOptions.IPV4.withReceiver((peer, data, arrival) -> {
            var bytes = new byte[data.remaining()];
            data.get(bytes);
            queue.add(new Relayed(peer, bytes));
        });
    }

    /// An allocation over `transport`: coturn grants the default lifetime of RFC 8656 section 7.2 when none is asked,
    /// relays on its configured address within its configured port range, and reports the client's address as
    /// the server saw it.
    private void allocate(String id, TurnTransport transport) throws Exception {
        var coturn = server();
        try (var client = connect(coturn, transport, Coturn.PASSWORD)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            assertEquals(Duration.ofSeconds(DEFAULT_LIFETIME), allocation.lifetime(),
                    "the lifetime without LIFETIME (RFC 8656 7.2: the default, 10 minutes)");
            comparisons.compared(id, "turn.lifetime.default", "RFC 8656 7.2, coturn's grant");
            var relayed = allocation.relayedAddress();
            assertEquals(coturn.address(), relayed.getAddress(), "the relayed address is coturn's relay-ip");
            assertTrue(coturn.relayPort(relayed.getPort()), "relayed port " + relayed.getPort()
                    + " outside coturn's range " + coturn.relayRange());
            comparisons.compared(id, "turn.relayed-address", "coturn's relay-ip and port range");
            var mapped = allocation.mappedAddress().orElseThrow(() -> new AssertionError(
                    "no XOR-MAPPED-ADDRESS (RFC 8656 7.3: a success response includes it)"));
            assertEquals(client.localAddress().getPort(), mapped.getPort(),
                    "XOR-MAPPED-ADDRESS is the client's own socket, as coturn saw it");
            assertTrue(mapped.getAddress().isLoopbackAddress(), "XOR-MAPPED-ADDRESS is on loopback: " + mapped);
            comparisons.compared(id, "turn.mapped-address", "the client socket's own port");
        }
    }

    /// The lifetime coturn grants a request of `requested` seconds, by RFC 8656 section 7.2: the smaller of the
    /// request and the server's maximum ([Coturn#MAX_ALLOCATE_LIFETIME]), or the default when that is smaller than
    /// the default; read from coturn's own response on the wire and from Parley's allocation.
    private void lifetime(String id, long requested) throws Exception {
        var coturn = server();
        var expected = Math.max(DEFAULT_LIFETIME, Math.min(requested, Coturn.MAX_ALLOCATE_LIFETIME));
        try (var tap = UdpTap.start(new InetSocketAddress(coturn.address(), coturn.port()));
             var client = connectThrough(tap, Coturn.PASSWORD)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withLifetime(Duration.ofSeconds(requested)),
                    TIMEOUT);
            var success = lastSuccess(tap, StunReading.ALLOCATE);
            assertEquals(expected, success.lifetime().orElseThrow(), "coturn's LIFETIME (RFC 8656 7.2)");
            assertEquals(Duration.ofSeconds(expected), allocation.lifetime(), "the lifetime Parley reports");
            var request = tap.messages().stream().filter(seen -> seen.toServer()
                    && seen.message().is(StunReading.ALLOCATE, StunReading.REQUEST)
                    && seen.message().attribute(StunReading.MESSAGE_INTEGRITY).isPresent()).toList().getLast();
            assertEquals(requested, request.message().lifetime().orElseThrow(), "the LIFETIME Parley asked for");
            comparisons.compared(id, "turn.lifetime.requested", "RFC 8656 7.2, coturn's LIFETIME on the wire");
        }
    }

    /// What Parley reports of its allocation is what coturn said: XOR-RELAYED-ADDRESS, XOR-MAPPED-ADDRESS and
    /// LIFETIME of the Allocate success response, read from the wire.
    private void wire(String id) throws Exception {
        var coturn = server();
        try (var tap = UdpTap.start(new InetSocketAddress(coturn.address(), coturn.port()));
             var client = connectThrough(tap, Coturn.PASSWORD)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            var success = lastSuccess(tap, StunReading.ALLOCATE);
            assertEquals(success.xorAddress(StunReading.XOR_RELAYED_ADDRESS), Optional.of(allocation.relayedAddress()),
                    "XOR-RELAYED-ADDRESS");
            assertEquals(success.xorAddress(StunReading.XOR_MAPPED_ADDRESS), allocation.mappedAddress(),
                    "XOR-MAPPED-ADDRESS");
            assertEquals(Duration.ofSeconds(success.lifetime().orElseThrow()), allocation.lifetime(), "LIFETIME");
            comparisons.compared(id, "turn.allocate-response", "coturn's Allocate success, read by RFC 8489 14.2");
            var challenge = tap.messages().stream()
                    .filter(seen -> !seen.toServer() && seen.message().is(StunReading.ALLOCATE, StunReading.ERROR))
                    .findFirst().orElseThrow(() -> new AssertionError("coturn sent no 401 challenge"));
            assertEquals(OptionalInt.of(401), challenge.message().errorCode(), "the first answer is the challenge");
            var signed = tap.messages().stream().filter(seen -> seen.toServer()
                    && seen.message().is(StunReading.ALLOCATE, StunReading.REQUEST)
                    && seen.message().attribute(StunReading.MESSAGE_INTEGRITY).isPresent()).findFirst().orElseThrow();
            assertEquals(challenge.message().text(StunReading.NONCE), signed.message().text(StunReading.NONCE),
                    "the signed Allocate carries the challenge's NONCE (RFC 8489 9.2.4)");
            assertEquals(challenge.message().text(StunReading.REALM), signed.message().text(StunReading.REALM),
                    "the signed Allocate carries the challenge's REALM");
            assertEquals(Optional.of(Coturn.USER), signed.message().text(StunReading.USERNAME), "USERNAME");
            comparisons.compared(id, "turn.long-term-credentials", "RFC 8489 9.2.4, coturn's challenge on the wire");
        }
    }

    /// Datagrams of several sizes relayed both ways over `transport`, through Send and Data indications or through a
    /// channel: the peer receives each one whole from the relayed address, and the client each reply with the peer's
    /// address. A channel number is in the range of RFC 8656 section 12, and over UDP the data after the binding goes
    /// as ChannelData of that number, never as a Send indication.
    private void relay(String id, TurnTransport transport, boolean channel) throws Exception {
        var coturn = server();
        var received = new LinkedBlockingQueue<Relayed>();
        try (var tap = transport == TurnTransport.UDP
                ? UdpTap.start(new InetSocketAddress(coturn.address(), coturn.port())) : null;
             var client = tap != null ? connectThrough(tap, Coturn.PASSWORD) : connect(coturn, transport,
                     Coturn.PASSWORD);
             var peer = new DatagramSocket(new InetSocketAddress(LOOPBACK, 0))) {
            var allocation = client.allocate(receiving(received), TIMEOUT);
            var peerAddress = (InetSocketAddress) peer.getLocalSocketAddress();
            var bound = OptionalInt.empty();
            if (channel) {
                var number = allocation.bindChannel(peerAddress, TIMEOUT);
                assertTrue(number >= 0x4000 && number <= 0x4FFF, "channel number " + Integer.toHexString(number)
                        + " (RFC 8656 12: 0x4000 to 0x4FFF)");
                bound = OptionalInt.of(number);
            } else {
                allocation.createPermission(peerAddress.getAddress(), TIMEOUT);
            }
            var marker = tap == null ? 0 : tap.datagrams().size();
            var sizes = List.of(1, 4, 99, 1000, Math.min(1200, allocation.maxPayloadSize()));
            peer.setSoTimeout((int) TIMEOUT.toMillis());
            for (var index = 0; index < sizes.size(); index++) {
                var data = Payload.generated(false, sizes.get(index), 900 + index).data();
                allocation.send(ByteBuffer.wrap(data), peerAddress);
                var packet = new DatagramPacket(new byte[2048], 2048);
                peer.receive(packet);
                assertArrayEquals(data, Arrays.copyOf(packet.getData(), packet.getLength()),
                        "the peer received datagram " + index);
                assertEquals(allocation.relayedAddress(), packet.getSocketAddress(),
                        "the peer received from the relayed address");
                var reply = Payload.generated(false, sizes.get(index), 950 + index).data();
                peer.send(new DatagramPacket(reply, reply.length, allocation.relayedAddress()));
                var relayed = received.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
                assertNotNull(relayed, "the client received no reply " + index);
                assertArrayEquals(reply, relayed.data(), "the client received reply " + index);
                assertEquals(peerAddress, relayed.peer(), "the client names the peer of reply " + index);
            }
            comparisons.compared(id, "turn.relay." + (channel ? "channel" : "indication") + "." + name(transport),
                    "coturn: what it relayed, at the peer");
            if (tap != null && bound.isPresent()) {
                var after = tap.datagrams().subList(marker, tap.datagrams().size());
                var channelData = 0;
                for (var datagram : after) {
                    if (!datagram.toServer()) {
                        continue;
                    }
                    var number = StunReading.channelData(datagram.data());
                    var message = StunReading.parse(datagram.data());
                    assertFalse(message.isPresent() && message.get().is(StunReading.SEND, StunReading.INDICATION),
                            "a Send indication to a bound peer (RFC 8656 12.4: ChannelData once bound)");
                    if (number.isPresent()) {
                        assertEquals(bound, number, "ChannelData of another channel");
                        channelData++;
                    }
                }
                assertEquals(sizes.size(), channelData, "the datagrams sent as ChannelData");
                comparisons.compared(id, "turn.channel-data", "RFC 8656 12.4, read on the wire");
            }
        }
    }

    /// Coturn relays a peer's datagram only once a permission names the peer's address (RFC 8656 section 9): a peer
    /// on another loopback address is dropped until Parley installs its permission, then relayed.
    private void permission(String id) throws Exception {
        var coturn = server();
        var received = new LinkedBlockingQueue<Relayed>();
        var other = InetAddress.getByAddress(new byte[]{127, 0, 0, 2});
        try (var client = connect(coturn, TurnTransport.UDP, Coturn.PASSWORD);
             var permitted = new DatagramSocket(new InetSocketAddress(LOOPBACK, 0));
             var stranger = new DatagramSocket(new InetSocketAddress(other, 0))) {
            var allocation = client.allocate(receiving(received), TIMEOUT);
            allocation.createPermission(LOOPBACK, TIMEOUT);
            var early = new byte[]{1, 2, 3};
            stranger.send(new DatagramPacket(early, early.length, allocation.relayedAddress()));
            var known = new byte[]{4, 5, 6};
            permitted.send(new DatagramPacket(known, known.length, allocation.relayedAddress()));
            var first = received.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            assertNotNull(first, "the permitted peer's datagram was not relayed");
            assertArrayEquals(known, first.data(), "the permitted peer's datagram");
            assertNull(received.poll(SILENCE.toMillis(), TimeUnit.MILLISECONDS),
                    "coturn relayed a peer without a permission");
            allocation.createPermission(other, TIMEOUT);
            var late = new byte[]{7, 8, 9};
            stranger.send(new DatagramPacket(late, late.length, allocation.relayedAddress()));
            var second = received.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
            assertNotNull(second, "the newly permitted peer's datagram was not relayed");
            assertArrayEquals(late, second.data(), "the newly permitted peer's datagram");
            assertEquals(other, second.peer().getAddress(), "the newly permitted peer");
            comparisons.compared(id, "turn.permission", "coturn: what it relayed, RFC 8656 9");
        }
    }

    /// Past coturn's `stale-nonce` lifetime a request is answered 438 Stale Nonce; Parley retries it with the NONCE of
    /// that answer and the request succeeds (RFC 8489 section 9.2.5, RFC 8656 section 7.2).
    private void staleNonce(String id) throws Exception {
        var staleAfter = 4;
        try (var coturn = Coturn.start(Coturn.Options.of("stale-nonce", LOOPBACK).withStaleNonce(staleAfter));
             var tap = UdpTap.start(new InetSocketAddress(coturn.address(), coturn.port()));
             var client = connectThrough(tap, Coturn.PASSWORD);
             var peer = new DatagramSocket(new InetSocketAddress(LOOPBACK, 0))) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            Thread.sleep(Duration.ofSeconds(staleAfter + 3));
            allocation.createPermission(LOOPBACK, TIMEOUT);
            var messages = tap.messages();
            var stale = messages.stream().filter(seen -> !seen.toServer()
                    && seen.message().is(StunReading.CREATE_PERMISSION, StunReading.ERROR)
                    && seen.message().errorCode().equals(OptionalInt.of(438))).findFirst()
                    .orElseThrow(() -> new AssertionError("coturn sent no 438 to CreatePermission past stale-nonce="
                            + staleAfter + " (log " + coturn.log() + ")"));
            var retry = messages.stream().filter(seen -> seen.toServer() && seen.nanos() > stale.nanos()
                    && seen.message().is(StunReading.CREATE_PERMISSION, StunReading.REQUEST)).findFirst()
                    .orElseThrow(() -> new AssertionError("Parley did not retry CreatePermission after a 438"));
            assertEquals(stale.message().text(StunReading.NONCE), retry.message().text(StunReading.NONCE),
                    "the retry carries the NONCE of the 438 (RFC 8489 9.2.5)");
            assertTrue(messages.stream().anyMatch(seen -> !seen.toServer() && seen.nanos() > retry.nanos()
                            && seen.message().is(StunReading.CREATE_PERMISSION, StunReading.SUCCESS)),
                    "coturn accepted the retry");
            var data = new byte[]{42};
            allocation.send(ByteBuffer.wrap(data), (InetSocketAddress) peer.getLocalSocketAddress());
            peer.setSoTimeout((int) TIMEOUT.toMillis());
            var packet = new DatagramPacket(new byte[16], 16);
            peer.receive(packet);
            assertEquals(1, packet.getLength(), "the permission works after the retry");
            comparisons.compared(id, "turn.stale-nonce", "RFC 8489 9.2.5, coturn's 438 on the wire");
        }
    }

    /// Wrong credentials: the allocation fails with 401 and Parley does not send the same credentials a second time
    /// (RFC 8489 section 9.2.5): over UDP the wire holds exactly two Allocate transactions, the unauthenticated one
    /// and one signed attempt.
    private void wrongPassword(String id, TurnTransport transport) throws Exception {
        var coturn = server();
        try (var tap = transport == TurnTransport.UDP
                ? UdpTap.start(new InetSocketAddress(coturn.address(), coturn.port())) : null;
             var client = tap != null ? connectThrough(tap, "wrong") : connect(coturn, transport, "wrong")) {
            var failure = assertThrows(TurnException.class,
                    () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
            assertEquals(OptionalInt.of(401), failure.errorCode(), "the error of a wrong password: " + failure);
            comparisons.compared(id, "turn.wrong-password." + name(transport), "coturn's 401");
            if (tap != null) {
                Thread.sleep(SILENCE);
                var transactions = new HashSet<String>();
                for (var seen : tap.messages()) {
                    if (seen.toServer() && seen.message().is(StunReading.ALLOCATE, StunReading.REQUEST)) {
                        transactions.add(seen.message().transactionId());
                    }
                }
                assertEquals(2, transactions.size(), "Allocate transactions on the wire (RFC 8489 9.2.5: no retry "
                        + "with the same credentials after a 401 to a signed request)");
                comparisons.compared(id, "turn.no-retry-after-401", "RFC 8489 9.2.5, read on the wire");
            }
        }
    }

    /// Closing an allocation sends a Refresh with a zero LIFETIME, which deletes it (RFC 8656 section 7.3): coturn,
    /// allowing one allocation per user, refuses a second while the first exists (486, RFC 8656 section 7.2) and
    /// accepts one soon after the first is closed. Over UDP closing the socket tells coturn nothing, so only the
    /// zero-lifetime refresh frees the quota.
    private void zeroLifetime(String id) throws Exception {
        try (var coturn = Coturn.start(Coturn.Options.of("quota", LOOPBACK).withUserQuota(1));
             var tap = UdpTap.start(new InetSocketAddress(coturn.address(), coturn.port()))) {
            var first = connectThrough(tap, Coturn.PASSWORD);
            try {
                var allocation = first.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
                try (var second = connect(coturn, TurnTransport.UDP, Coturn.PASSWORD)) {
                    var refused = assertThrows(TurnException.class,
                            () -> second.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
                    assertEquals(OptionalInt.of(486), refused.errorCode(), "a second allocation over the quota");
                }
                allocation.close();
            } finally {
                first.close();
            }
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            while (true) {
                try (var third = connect(coturn, TurnTransport.UDP, Coturn.PASSWORD)) {
                    third.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
                    break;
                } catch (TurnException quota) {
                    if (quota.errorCode().equals(OptionalInt.of(486)) && System.nanoTime() - deadline < 0) {
                        Thread.sleep(250);
                        continue;
                    }
                    throw new AssertionError("coturn still counts the closed allocation 5 s later: " + quota
                            + " (log " + coturn.log() + ")", quota);
                }
            }
            var deletion = tap.messages().stream().filter(seen -> seen.toServer()
                    && seen.message().is(StunReading.REFRESH, StunReading.REQUEST)
                    && seen.message().lifetime().equals(java.util.OptionalLong.of(0))).findFirst();
            assertTrue(deletion.isPresent(), "no Refresh with LIFETIME 0 on the wire (RFC 8656 7.3)");
            comparisons.compared(id, "turn.zero-lifetime", "coturn's user-quota, RFC 8656 7.3 on the wire");
        }
    }

    /// A `turns:` server is authenticated by the name the client connects to (RFC 7065 section 3, RFC 6125): coturn's
    /// certificate names only `localhost`, so a connection to `127.0.0.1` must fail and allocate nothing.
    private void tlsNameMismatch(String id) throws Exception {
        var coturn = server();
        var stack = NetworkStack.system(Thread.ofVirtual().name("stacks-tls-", 0).factory(), coturn.clientContext());
        var server = new TurnServer("127.0.0.1", coturn.tlsPort(), TurnTransport.TLS);
        var failure = assertThrows(IOException.class, () -> {
            try (var client = TurnClient.connect(server, new TurnCredentials(Coturn.USER, Coturn.PASSWORD), stack,
                    MonotonicClock.system(), TIMEOUT)) {
                client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            }
        }, "a TLS connection to 127.0.0.1 accepted a certificate that names only localhost");
        assertNotNull(failure);
        comparisons.compared(id, "turn.tls-server-name", "RFC 7065 3, RFC 6125 6.4: coturn's certificate");
    }

    /// An allocation, a permission and a channel kept 660 seconds, past the permission lifetime (300 s) and the
    /// allocation and channel lifetimes (600 s), with data both ways every minute: coturn relays only what its
    /// refreshes kept, so every exchange succeeding is the proof; the wire must show a Refresh before the allocation
    /// expired and a permission refresh (CreatePermission or ChannelBind) within every 300 seconds (RFC 8656 sections
    /// 7.3, 9 and 12).
    private void keepalive(String id) throws Exception {
        var coturn = server();
        var received = new LinkedBlockingQueue<Relayed>();
        try (var tap = UdpTap.start(new InetSocketAddress(coturn.address(), coturn.port()));
             var client = connectThrough(tap, Coturn.PASSWORD);
             var peer = new DatagramSocket(new InetSocketAddress(LOOPBACK, 0))) {
            var allocation = client.allocate(receiving(received), TIMEOUT);
            var start = System.nanoTime();
            var peerAddress = (InetSocketAddress) peer.getLocalSocketAddress();
            allocation.bindChannel(peerAddress, TIMEOUT);
            peer.setSoTimeout((int) TIMEOUT.toMillis());
            for (var minute = 0; minute <= 11; minute++) {
                var data = new byte[]{(byte) minute, 1};
                allocation.send(ByteBuffer.wrap(data), peerAddress);
                var packet = new DatagramPacket(new byte[16], 16);
                try {
                    peer.receive(packet);
                } catch (SocketTimeoutException lost) {
                    throw new AssertionError("coturn relayed nothing to the peer at minute " + minute + " (log "
                            + coturn.log() + ")", lost);
                }
                var reply = new byte[]{(byte) minute, 2};
                peer.send(new DatagramPacket(reply, reply.length, allocation.relayedAddress()));
                var relayed = received.poll(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS);
                assertNotNull(relayed, "coturn relayed nothing to the client at minute " + minute);
                assertArrayEquals(reply, relayed.data(), "the reply at minute " + minute);
                if (minute < 11) {
                    Thread.sleep(Duration.ofSeconds(60));
                }
            }
            var messages = tap.messages();
            var refreshes = messages.stream().filter(seen -> !seen.toServer()
                    && seen.message().is(StunReading.REFRESH, StunReading.SUCCESS)).map(UdpTap.Seen::nanos).toList();
            assertFalse(refreshes.isEmpty(), "no Refresh success on the wire in 660 s");
            assertTrue(refreshes.getFirst() - start < Duration.ofSeconds(DEFAULT_LIFETIME).toNanos(),
                    "the first Refresh came after the allocation's 600 s");
            var permissions = new ArrayList<Long>();
            var bindings = new ArrayList<Long>();
            for (var seen : messages) {
                if (seen.toServer()) {
                    continue;
                }
                if (seen.message().is(StunReading.CREATE_PERMISSION, StunReading.SUCCESS)) {
                    permissions.add(seen.nanos());
                } else if (seen.message().is(StunReading.CHANNEL_BIND, StunReading.SUCCESS)) {
                    permissions.add(seen.nanos());
                    bindings.add(seen.nanos());
                }
            }
            permissions.sort(Long::compare);
            var previous = start;
            for (var at : permissions) {
                assertTrue(at - previous < Duration.ofSeconds(PERMISSION_LIFETIME).toNanos(),
                        "a gap of " + Duration.ofNanos(at - previous) + " between permission refreshes");
                previous = at;
            }
            assertTrue(System.nanoTime() - previous < Duration.ofSeconds(PERMISSION_LIFETIME).toNanos(),
                    "the permission was last refreshed " + Duration.ofNanos(System.nanoTime() - previous) + " ago");
            assertTrue(bindings.size() >= 2 && bindings.get(1) - bindings.get(0)
                            < Duration.ofSeconds(CHANNEL_LIFETIME).toNanos(),
                    "the channel binding was not refreshed within 600 s: " + bindings.size() + " bindings");
            comparisons.compared(id, "turn.keepalive", "coturn: what it relayed after every lifetime, RFC 8656 7.3, "
                    + "9, 12 on the wire");
        }
    }

    /// {@return the last success response of `method` coturn sent through `tap`}
    private static StunReading.Message lastSuccess(UdpTap tap, int method) {
        return tap.messages().stream().filter(seen -> !seen.toServer() && seen.message().is(method,
                StunReading.SUCCESS)).map(UdpTap.Seen::message).reduce((first, second) -> second)
                .orElseThrow(() -> new AssertionError("coturn sent no success response to method " + method));
    }
}
