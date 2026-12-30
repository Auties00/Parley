package com.github.auties00.parley.turn;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.diagnostics.JfrCapture;

import java.util.OptionalInt;
import java.util.Optional;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.stun.StunAddressFamily;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunAttribute.ErrorCode;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Drives the TURN client against [TestTurnServer] over UDP, TCP and TLS, with a peer on a plain UDP socket.
@DisplayName("TurnClient")
class TurnClientTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private TestTurnServer server;
    private NetworkStack stack;
    private DatagramChannel peer;

    @BeforeEach
    void start() throws IOException {
        server = TestTurnServer.start();
        stack = NetworkStack.system(Thread.ofVirtual().name("turn-test-", 0).factory(), TestCertificates.clientContext());
        peer = DatagramChannel.open().bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0));
        peer.socket().setSoTimeout(5_000);
    }

    @AfterEach
    void stop() throws IOException {
        server.close();
        peer.close();
    }

    private InetSocketAddress peerAddress() throws IOException {
        return (InetSocketAddress) peer.getLocalAddress();
    }

    private TurnClient connect(TurnTransport transport) throws IOException {
        return TurnClient.connect(server.turnServer(transport), server.credentials(), stack, MonotonicClock.system(), TIMEOUT);
    }

    private static byte[] receiveOnPeer(DatagramChannel peer) throws IOException {
        var buffer = ByteBuffer.allocate(2048);
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        peer.configureBlocking(false);
        try {
            while (System.nanoTime() < deadline) {
                if (peer.receive(buffer) != null) {
                    buffer.flip();
                    var bytes = new byte[buffer.remaining()];
                    buffer.get(bytes);
                    return bytes;
                }
                Thread.onSpinWait();
                Thread.yield();
            }
            throw new AssertionError("the peer received nothing");
        } finally {
            peer.configureBlocking(true);
        }
    }

    @ParameterizedTest
    @EnumSource(TurnTransport.class)
    @DisplayName("allocates after the 401 challenge and relays both ways with Send/Data and with a channel")
    void relaysBothWays(TurnTransport transport) throws Exception {
        try (var client = connect(transport)) {
            var received = new LinkedBlockingQueue<byte[]>();
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) -> {
                var bytes = new byte[data.remaining()];
                data.get(bytes);
                received.add(bytes);
            }), TIMEOUT);
            assertEquals(1, server.challenges());
            assertEquals(server.relayedAddresses().getFirst(), allocation.relayedAddress());
            assertTrue(allocation.mappedAddress().isPresent());
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            assertTrue(allocation.hasPermission(peerAddress().getAddress()));

            allocation.send(ByteBuffer.wrap(new byte[]{1, 2, 3}), peerAddress());
            assertEquals(List.of((byte) 1, (byte) 2, (byte) 3), toList(receiveOnPeer(peer)));
            assertEquals(1, server.sendIndications());

            peer.send(ByteBuffer.wrap(new byte[]{4, 5}), allocation.relayedAddress());
            assertEquals(List.of((byte) 4, (byte) 5), toList(received.poll(5, TimeUnit.SECONDS)));

            var channel = allocation.bindChannel(peerAddress(), TIMEOUT);
            assertTrue(channel >= 0x4000 && channel <= 0x4FFF);
            assertEquals(channel, allocation.bindChannel(peerAddress(), TIMEOUT));
            assertEquals(1, server.channelBinds());

            allocation.send(ByteBuffer.wrap(new byte[]{6, 7, 8, 9, 10}), peerAddress());
            assertEquals(List.of((byte) 6, (byte) 7, (byte) 8, (byte) 9, (byte) 10), toList(receiveOnPeer(peer)));
            assertEquals(1, server.channelDataMessages());

            peer.send(ByteBuffer.wrap(new byte[]{11}), allocation.relayedAddress());
            assertEquals(List.of((byte) 11), toList(received.poll(5, TimeUnit.SECONDS)));
            assertTrue(allocation.maxPayloadSize() > 1000);
        }
        assertEquals(1, server.deallocations());
    }

    @Test
    @DisplayName("drops data from a peer without a permission")
    void permissionsFilter() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var received = new LinkedBlockingQueue<byte[]>();
            var allocation = client.allocate(TurnAllocationOptions.IPV4
                    .withReceiver((source, data, arrival) -> received.add(new byte[data.remaining()])), TIMEOUT);
            peer.send(ByteBuffer.wrap(new byte[]{1}), allocation.relayedAddress());
            assertEquals(null, received.poll(300, TimeUnit.MILLISECONDS));
        }
    }

    @Test
    @DisplayName("retries a request after 438 Stale Nonce")
    void staleNonce() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            server.staleNonceOnce();
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            assertEquals(1, server.permissionRequests());
        }
    }

    @Test
    @DisplayName("negotiates the SHA-256 password algorithm and MESSAGE-INTEGRITY-SHA256")
    void sha256() throws Exception {
        server.requireSha256(true);
        try (var client = connect(TurnTransport.TCP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            assertEquals(1, server.permissionRequests());
        }
    }

    @Test
    @DisplayName("does not retry a challenge whose PASSWORD-ALGORITHMS lists no supported algorithm, even without the nonce cookie")
    void unsupportedAlgorithmsOnly() throws Exception {
        // 0x7777 is no algorithm RFC 8489 or its registry defines
        server.offerPasswordAlgorithms(List.of(0x7777));
        try (var client = connect(TurnTransport.UDP)) {
            var failure = assertThrows(TurnException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
            assertTrue(failure.getMessage().contains("no supported password algorithm"), failure.getMessage());
            assertEquals(0, server.allocations());
        }
    }

    @Test
    @DisplayName("records allocations and refusals in parley.TurnAllocation")
    void recorded() throws Exception {
        // the events of these clients alone: another client of the JVM allocates and fails too
        var connection = "tur" + java.util.UUID.randomUUID().toString().substring(0, 12);
        var context = com.github.auties00.parley.diagnostics.LogContext.EMPTY.withConnection(connection);
        try (var jfr = JfrCapture.of("parley.TurnAllocation")) {
            try (var client = context.call(() -> connect(TurnTransport.UDP))) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
                var event = jfr.await("parley.TurnAllocation", recorded -> connection.equals(recorded.getString(
                        "connection")) && "SUCCEEDED".equals(recorded.getString("outcome")));
                assertEquals("ALLOCATE", event.getString("operation"));
                assertEquals("turn", event.getString("component"));
                assertTrue(jfr.dumped("parley.TurnAllocation").stream().anyMatch(recorded ->
                        allocation.relayedAddress().toString().equals(recorded.getString("relayedAddress"))));
                assertTrue(event.getLong("lifetime") > 0);
            }
            try (var client = context.call(() -> TurnClient.connect(server.turnServer(TurnTransport.UDP),
                    new TurnCredentials(TestTurnServer.USERNAME, "wrong"), stack, MonotonicClock.system(), TIMEOUT))) {
                assertThrows(TurnException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
                var event = jfr.await("parley.TurnAllocation", recorded -> connection.equals(recorded.getString(
                        "connection")) && "FAILED".equals(recorded.getString("outcome")));
                assertEquals(401, event.getInt("errorCode"));
            }
        }
    }

    @Test
    @DisplayName("fails with 401 when the credentials are wrong")
    void wrongCredentials() throws Exception {
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), new TurnCredentials(TestTurnServer.USERNAME, "wrong"),
                stack, MonotonicClock.system(), TIMEOUT)) {
            var failure = assertThrows(TurnException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
            assertEquals(401, failure.errorCode().orElseThrow());
        }
    }

    @Test
    @DisplayName("drops DONT-FRAGMENT and retries when the server does not understand it")
    void dontFragment() throws Exception {
        server.rejectDontFragment(true);
        try (var client = connect(TurnTransport.UDP)) {
            var options = TurnAllocationOptions.IPV4.withDontFragment(true);
            var allocation = client.allocate(options, TIMEOUT);
            assertTrue(allocation.isActive());
        }
    }

    @Test
    @DisplayName("allocates an IPv6 relayed address when the host has IPv6 loopback")
    void ipv6Relay() throws Exception {
        assumeTrue(ipv6LoopbackAvailable());
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV6, TIMEOUT);
            assertTrue(allocation.relayedAddress().getAddress() instanceof Inet6Address);
        }
    }

    @Test
    @DisplayName("times out against a silent server")
    void silentServer() throws Exception {
        server.silent(true);
        try (var client = connect(TurnTransport.UDP)) {
            assertThrows(IOException.class, () -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofMillis(800)));
        }
    }

    @Test
    @DisplayName("refreshes the allocation, permissions and channels on its timers")
    void refreshTimers() throws Exception {
        var timers = new TurnTimers(Duration.ofSeconds(60), Duration.ofMillis(150), Duration.ofMillis(200), Duration.ofSeconds(1));
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack, MonotonicClock.system(), TIMEOUT, timers)) {
            var shortLived = TurnAllocationOptions.IPV4.withLifetime(Duration.ofSeconds(1));
            var allocation = client.allocate(shortLived, TIMEOUT);
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            allocation.bindChannel(peerAddress(), TIMEOUT);
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while ((server.refreshes() < 1 || server.permissionRequests() < 3 || server.channelBinds() < 3) && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(server.refreshes() >= 1, "refreshes " + server.refreshes());
            assertTrue(server.permissionRequests() >= 3, "permissions " + server.permissionRequests());
            assertTrue(server.channelBinds() >= 3, "channel binds " + server.channelBinds());
        }
    }

    @Test
    @DisplayName("fails an Allocate the server grants a zero lifetime, which deletes it (RFC 8656 7.3)")
    void zeroAllocateLifetime() throws Exception {
        server.grantLifetime(Duration.ZERO);
        try (var client = connect(TurnTransport.UDP)) {
            assertThrows(TurnException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
            assertTrue(client.allocation().isEmpty());
        }
    }

    @Test
    @DisplayName("treats a Refresh granted a zero lifetime as the deletion of the allocation and stops refreshing")
    void zeroRefreshLifetime() throws Exception {
        var timers = new TurnTimers(Duration.ofSeconds(60), Duration.ofSeconds(60), Duration.ofSeconds(60), Duration.ofSeconds(1));
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack, MonotonicClock.system(), TIMEOUT, timers)) {
            var shortLived = TurnAllocationOptions.IPV4.withLifetime(Duration.ofSeconds(1));
            var allocation = client.allocate(shortLived, TIMEOUT);
            server.grantLifetime(Duration.ZERO);
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (allocation.isActive() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertFalse(allocation.isActive());
            // a client that kept refreshing would send another Refresh within the 500 ms minimum interval
            Thread.sleep(1_000);
            assertEquals(1, server.refreshes(), "refreshes " + server.refreshes());
        }
    }

    @Test
    @DisplayName("retries a Refresh the server refused five seconds later and keeps the allocation it then refreshes")
    void refreshRetry() throws Exception {
        // an 11 s lifetime with a 6 s margin refreshes halfway, leaving 5.5 s: more than the 5 s retry interval
        var timers = new TurnTimers(Duration.ofSeconds(6), Duration.ofSeconds(60), Duration.ofSeconds(60), Duration.ofSeconds(1));
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack, MonotonicClock.system(), TIMEOUT, timers)) {
            server.failRefreshes(1);
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withLifetime(Duration.ofSeconds(11)), TIMEOUT);
            var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while (server.refreshes() < 1 && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(1, server.refreshes(), "refreshes " + server.refreshes());
            assertTrue(allocation.isActive());
            var attempts = server.refreshAttempts();
            assertEquals(2, attempts.size(), "attempts " + attempts.size());
            var gap = Duration.ofNanos(attempts.get(1) - attempts.get(0));
            assertTrue(gap.compareTo(Duration.ofMillis(4_500)) >= 0, "retried after " + gap);
        }
    }

    @Test
    @DisplayName("expires an allocation whose refreshes keep failing at its expiry, not at the next retry")
    void refreshExpiry() throws Exception {
        // a 2 s lifetime with a 1 s margin refreshes at 1 s; the retry is clamped from 5 s to the expiry at 2 s, where
        // the server no longer holds the allocation, so it fails the allocation instead of sending a second Refresh
        var timers = new TurnTimers(Duration.ofSeconds(1), Duration.ofSeconds(60), Duration.ofSeconds(60), Duration.ofSeconds(1));
        try (var jfr = JfrCapture.of("parley.TurnAllocation");
             var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack, MonotonicClock.system(), TIMEOUT, timers)) {
            server.failRefreshes(Integer.MAX_VALUE);
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withLifetime(Duration.ofSeconds(2)), TIMEOUT);
            var start = System.nanoTime();
            var deadline = start + TIMEOUT.toNanos();
            while (allocation.isActive() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertFalse(allocation.isActive());
            assertTrue(Duration.ofNanos(System.nanoTime() - start).compareTo(Duration.ofMillis(4_500)) < 0,
                    "the allocation stayed active past its expiry until the next retry");
            var attempts = server.refreshAttempts();
            assertEquals(1, attempts.size(), "attempts " + attempts.size());
            assertEquals(0, server.refreshes());
            assertThrows(TurnException.class, () -> allocation.send(ByteBuffer.wrap(new byte[]{1}), peerAddress()));
            jfr.await("parley.TurnAllocation", recorded -> "EXPIRED".equals(recorded.getString("operation")));
        }
    }

    @Test
    @DisplayName("marks the allocation inactive when the server forgets it")
    void allocationMismatch() throws Exception {
        try (var client = connect(TurnTransport.TCP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            server.close();
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (allocation.isActive() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertFalse(allocation.isActive());
            assertThrows(IOException.class, () -> allocation.send(ByteBuffer.wrap(new byte[1]), peerAddress()));
        }
    }

    @Test
    @DisplayName("refuses a second allocation on one client")
    void oneAllocation() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            assertNotNull(client.allocation().orElseThrow());
            assertThrows(IllegalStateException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
        }
    }

    @Test
    @DisplayName("deletes the granted allocation and keeps none when the thread factory refuses its refresh thread")
    void refusedRefreshThread() throws Exception {
        var refuse = new java.util.concurrent.atomic.AtomicBoolean(true);
        var threads = Thread.ofVirtual().name("turn-refresh-test-", 0).factory();
        // only the refresh thread is created inside the Allocate exchange
        java.util.concurrent.ThreadFactory factory = task -> refuse.get() && StackWalker.getInstance()
                .walk(frames -> frames.anyMatch(frame -> frame.getMethodName().equals("allocateExchange")))
                ? null : threads.newThread(task);
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(),
                NetworkStack.system(factory), MonotonicClock.system(), TIMEOUT)) {
            assertThrows(IllegalStateException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
            assertTrue(client.allocation().isEmpty(), "the client kept an allocation nothing refreshes");
            assertEquals(0, server.activeAllocations(), "the server kept the allocation");
            assertEquals(1, server.deallocations());
            refuse.set(false);
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            assertTrue(allocation.isActive());
            assertEquals(1, server.activeAllocations());
        }
    }

    @Test
    @DisplayName("parses turn: and turns: URIs per RFC 7065")
    void uris() {
        assertEquals(new TurnServer("example.org", 3478, TurnTransport.UDP), TurnServer.parse(URI.create("turn:example.org")));
        assertEquals(new TurnServer("example.org", 3478, TurnTransport.UDP), TurnServer.parse(URI.create("turn:example.org?transport=udp")));
        assertEquals(new TurnServer("example.org", 3478, TurnTransport.TCP), TurnServer.parse(URI.create("turn:example.org?transport=tcp")));
        assertEquals(new TurnServer("example.org", 5349, TurnTransport.TLS), TurnServer.parse(URI.create("turns:example.org")));
        assertEquals(new TurnServer("example.org", 443, TurnTransport.TLS), TurnServer.parse(URI.create("turns:example.org:443?transport=tcp")));
        assertEquals(new TurnServer("2001:db8::1", 3479, TurnTransport.UDP), TurnServer.parse(URI.create("turn:[2001:db8::1]:3479")));
        assertThrows(IllegalArgumentException.class, () -> TurnServer.parse(URI.create("turns:example.org?transport=udp")));
        assertThrows(IllegalArgumentException.class, () -> TurnServer.parse(URI.create("turn:example.org?transport=sctp")));
        assertThrows(IllegalArgumentException.class, () -> TurnServer.parse(URI.create("stun:example.org")));
        for (var transport : TurnTransport.values()) {
            var original = new TurnServer("2001:db8::1", 1234, transport);
            assertEquals(original, TurnServer.parse(original.toUri()));
        }
        assertFalse(new TurnCredentials("user", "secret").toString().contains("secret"));
    }

    @Test
    @DisplayName("refuses user information, non-IPv6 brackets, bad percent-encoding and signed ports in STUN and TURN URIs")
    void malformedUriHosts() {
        for (var authority : List.of("user@example.org", "[zz]", "[1.2.3.4]", "[v1.x]", "[::1%25]", "[::1%25a%2Fb]",
                "ex%C3%A9mple.org", "ex%2Fmple.org", "ex%6", "ex%zzmple.org", "example.org:+5", "example.org:-5",
                "example.org:", "example.org:000005", "example..org", ".example.org", "1.2.3.400", "1.2.3",
                "exa mple.org".replace(' ', '!'), "[::1]x", "example.org#frag", "[::1]:3478#frag")) {
            assertThrows(IllegalArgumentException.class, () -> TurnServer.parse(URI.create("turn:" + authority)), authority);
            assertThrows(IllegalArgumentException.class, () -> TurnServer.parse(URI.create("turns:" + authority)), authority);
            assertThrows(IllegalArgumentException.class,
                    () -> com.github.auties00.parley.stun.StunServer.parse(URI.create("stun:" + authority)), authority);
            assertThrows(IllegalArgumentException.class,
                    () -> com.github.auties00.parley.ice.IceServer.of("turn:" + authority, "u", "p"), authority);
            assertThrows(IllegalArgumentException.class,
                    () -> com.github.auties00.parley.ice.IceServer.of("stun:" + authority), authority);
        }
        assertEquals(new TurnServer("example.org", 3478, TurnTransport.UDP), TurnServer.parse(URI.create("turn:ex%61mple.org")));
        assertEquals(new TurnServer("example.org", 5, TurnTransport.UDP), TurnServer.parse(URI.create("turn:example.org:0005")));
        assertEquals(new TurnServer("example.org.", 3478, TurnTransport.UDP), TurnServer.parse(URI.create("turn:example.org.")));
        assertEquals(new TurnServer("exa_mple.org", 3478, TurnTransport.UDP), TurnServer.parse(URI.create("turn:exa_mple.org")));
        assertEquals(new TurnServer("192.0.2.1", 3478, TurnTransport.UDP), TurnServer.parse(URI.create("turn:192.0.2.1")));
        var zoned = TurnServer.parse(URI.create("turn:[fe80::1%25eth0]:3479"));
        assertEquals(new TurnServer("fe80::1%eth0", 3479, TurnTransport.UDP), zoned);
        assertEquals(URI.create("turn:[fe80::1%25eth0]:3479"), zoned.toUri());
        assertEquals(new com.github.auties00.parley.stun.StunServer("example.org", 3478, false),
                com.github.auties00.parley.stun.StunServer.parse(URI.create("stun:ex%61mple.org")));
        assertEquals(new com.github.auties00.parley.stun.StunServer("fe80::1%eth0", 3478, false),
                com.github.auties00.parley.stun.StunServer.parse(URI.create("stun:[fe80::1%25eth0]")));
    }

    /// Fails unless `host` is one the URI host grammar allows: an IPv6 address (and zone) or a name of letters, digits,
    /// `-`, `_` and dots.
    private static void assertWellFormedHost(String host, URI uri) {
        if (host.indexOf(':') >= 0) {
            var percent = host.indexOf('%');
            assertDoesNotThrow(() -> java.net.Inet6Address.ofLiteral(percent < 0 ? host : host.substring(0, percent)),
                    uri.toString());
            return;
        }
        assertTrue(host.matches("[A-Za-z0-9._-]+"), () -> uri + " gave host " + host);
        assertFalse(host.contains(".."), () -> uri + " gave host " + host);
    }

    @Test
    @DisplayName("throws only IllegalArgumentException when parsing random STUN and TURN URIs")
    void uriFuzz() {
        var random = FuzzInputs.random(9);
        var pieces = List.of("turn:", "turns:", "stun:", "stuns:", "example.org", "[", "]", "::1", "2001:db8::1", ":", "3478",
                "99999", "?", "transport=", "udp", "tcp", "&", "/", "", "a", "0", "@", "user", "%61", "%25", "eth0", "+",
                "zz", ".", "1.2.3.4", "256", "#", "fe80::1", "-", "_");
        for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
            var builder = new StringBuilder();
            for (var j = random.nextInt(7); j >= 0; j--) {
                builder.append(pieces.get(random.nextInt(pieces.size())));
            }
            URI uri;
            try {
                uri = URI.create(builder.toString());
            } catch (IllegalArgumentException notAUri) {
                continue;
            }
            try {
                var server = TurnServer.parse(uri);
                assertWellFormedHost(server.host(), uri);
                assertEquals(server, TurnServer.parse(server.toUri()));
            } catch (IllegalArgumentException expected) {
                // Malformed input fails this way only.
            }
            try {
                var server = com.github.auties00.parley.stun.StunServer.parse(uri);
                assertWellFormedHost(server.host(), uri);
                assertEquals(server, com.github.auties00.parley.stun.StunServer.parse(server.toUri()));
            } catch (IllegalArgumentException expected) {
                // Malformed input fails this way only.
            }
        }
    }

    @Test
    @DisplayName("refuses at construction the STUN and TURN hosts toUri() could not write or would write as another server")
    void malformedConstructedHosts() {
        for (var host : List.of("a b", "[::1]", "a?transport=tcp", "h/x", "a#b", "u@h", "ex%41mple.org", "::zz",
                "1.2.3.400", "example..org", "fe80::1%", "fe80::1%a/b", "éxample.org", "a\tb")) {
            for (var transport : TurnTransport.values()) {
                assertThrows(IllegalArgumentException.class, () -> new TurnServer(host, 3478, transport), host);
            }
            assertThrows(IllegalArgumentException.class,
                    () -> new com.github.auties00.parley.stun.StunServer(host, 3478, false), host);
            assertThrows(IllegalArgumentException.class,
                    () -> new com.github.auties00.parley.stun.StunServer(host, 3478, true), host);
        }
        for (var host : List.of("example.org", "example.org.", "exa_mple.org", "192.0.2.1", "2001:db8::1",
                "::ffff:192.0.2.1", "fe80::1%eth0")) {
            for (var transport : TurnTransport.values()) {
                var server = new TurnServer(host, 3478, transport);
                assertEquals(server, TurnServer.parse(server.toUri()), host);
            }
            var stun = new com.github.auties00.parley.stun.StunServer(host, 3478, true);
            assertEquals(stun, com.github.auties00.parley.stun.StunServer.parse(stun.toUri()), host);
        }
    }

    @Test
    @DisplayName("round-trips through its URI every STUN and TURN server a random host constructs")
    void constructedHostFuzz() {
        var random = FuzzInputs.random(33);
        var pieces = List.of("example", ".", "org", "[", "]", "::1", "2001:db8::1", ":", "?", "transport=tcp", "/",
                "#", "@", "%", "%41", "%25", "eth0", " ", "-", "_", "1.2.3.4", "256", "zz", "~", "é", "");
        for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
            var builder = new StringBuilder();
            for (var j = random.nextInt(5); j >= 0; j--) {
                builder.append(pieces.get(random.nextInt(pieces.size())));
            }
            var host = builder.toString();
            for (var transport : TurnTransport.values()) {
                TurnServer server;
                try {
                    server = new TurnServer(host, 1 + random.nextInt(0xFFFF), transport);
                } catch (IllegalArgumentException refused) {
                    continue;
                }
                var uri = server.toUri();
                assertEquals(server, TurnServer.parse(uri), host);
            }
            com.github.auties00.parley.stun.StunServer stun;
            try {
                stun = new com.github.auties00.parley.stun.StunServer(host, 1 + random.nextInt(0xFFFF), random.nextBoolean());
            } catch (IllegalArgumentException refused) {
                continue;
            }
            assertEquals(stun, com.github.auties00.parley.stun.StunServer.parse(stun.toUri()), host);
        }
    }

    @Test
    @DisplayName("frames ChannelData with and without stream padding, and survives fuzzing")
    void channelData() {
        var unpadded = ChannelData.encode(0x4001, ByteBuffer.wrap(new byte[]{1, 2, 3}), false);
        assertEquals(7, unpadded.remaining());
        assertTrue(ChannelData.isChannelData(unpadded));
        assertEquals(0x4001, ChannelData.channel(unpadded));
        assertEquals(ByteBuffer.wrap(new byte[]{1, 2, 3}), ChannelData.payload(unpadded));
        var padded = ChannelData.encode(0x4001, ByteBuffer.wrap(new byte[]{1, 2, 3}), true);
        assertEquals(8, padded.remaining());
        assertEquals(8, ChannelData.streamFrameLength(padded));
        assertFalse(ChannelData.isChannelData(ByteBuffer.wrap(new byte[]{0x50, 0, 0, 0})));
        var random = FuzzInputs.random(3);
        for (var i = 0; i < FuzzInputs.iterations(10_000); i++) {
            var bytes = new byte[random.nextInt(12)];
            random.nextBytes(bytes);
            var buffer = ByteBuffer.wrap(bytes);
            if (ChannelData.isChannelData(buffer)) {
                assertTrue(ChannelData.payload(buffer).remaining() <= bytes.length - 4);
            }
        }
        assertEquals(StunAttribute.DontFragment.TYPE, 0x001A);
    }

    @Test
    @DisplayName("follows 300 Try Alternate to the named server with the same credentials")
    void alternateServer() throws Exception {
        try (var alternate = TestTurnServer.start()) {
            server.redirectTo(alternate.udpAddress());
            try (var client = connect(TurnTransport.UDP)) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
                assertEquals(0, server.allocations());
                assertEquals(1, alternate.allocations());
                assertEquals(alternate.udpAddress(), client.serverAddress());
                assertEquals(alternate.relayedAddresses().getFirst(), allocation.relayedAddress());
                allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
                allocation.send(ByteBuffer.wrap(new byte[]{9}), peerAddress());
                assertEquals(List.of((byte) 9), toList(receiveOnPeer(peer)));
            }
        }
    }

    @Test
    @DisplayName("ignores an unsigned 300 Try Alternate answering an Allocate signed with the long-term key (RFC 8489 9.2.5)")
    void forgedRedirect() throws Exception {
        try (var attacker = TestTurnServer.start()) {
            server.forgeUnsignedAllocateResponse(request -> request.errorResponse(ErrorCode.TRY_ALTERNATE, "Try Alternate",
                    List.of(new StunAttribute.AlternateServer(attacker.udpAddress()))));
            try (var client = connect(TurnTransport.UDP)) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
                assertEquals(server.udpAddress(), client.serverAddress());
                assertEquals(1, server.allocations());
                assertEquals(0, attacker.allocations());
                assertEquals(0, attacker.challenges());
                assertTrue(allocation.isActive());
            }
        }
    }

    @Test
    @DisplayName("ignores an unsigned 420 listing DONT-FRAGMENT answering a signed Allocate, keeping DONT-FRAGMENT")
    void forgedUnknownAttribute() throws Exception {
        server.forgeUnsignedAllocateResponse(request -> request.errorResponse(ErrorCode.UNKNOWN_ATTRIBUTE,
                "Unknown Attribute", List.of(new StunAttribute.UnknownAttributes(List.of(StunAttribute.DontFragment.TYPE)))));
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withDontFragment(true), TIMEOUT);
            assertTrue(allocation.isActive());
            assertEquals(1, server.allocations());
            assertTrue(server.lastAllocate().orElseThrow().has(StunAttribute.DontFragment.class));
        }
    }

    @Test
    @DisplayName("follows a redirection once per server and fails with 300 on a loop")
    void alternateLoop() throws Exception {
        server.redirectTo(server.udpAddress());
        try (var client = connect(TurnTransport.UDP)) {
            var failure = assertThrows(TurnException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
            assertEquals(300, failure.errorCode().orElseThrow());
        }
    }

    @Test
    @DisplayName("stays on the first server and closes both sockets when the thread factory refuses the reader of a 300 redirect")
    void refusedRedirectReader() throws Exception {
        try (var alternate = TestTurnServer.start()) {
            server.redirectTo(alternate.udpAddress());
            var refuse = new java.util.concurrent.atomic.AtomicBoolean();
            var endpoints = new java.util.concurrent.CopyOnWriteArrayList<java.util.concurrent.atomic.AtomicBoolean>();
            var delegate = stack;
            var refusing = new NetworkStack() {
                @Override
                public com.github.auties00.parley.net.DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
                    var endpoint = delegate.bindUdp(local);
                    var closed = new java.util.concurrent.atomic.AtomicBoolean();
                    endpoints.add(closed);
                    return new com.github.auties00.parley.net.DatagramEndpoint() {
                        @Override
                        public InetSocketAddress localAddress() {
                            return endpoint.localAddress();
                        }

                        @Override
                        public void send(ByteBuffer datagram, InetSocketAddress remote) throws IOException {
                            endpoint.send(datagram, remote);
                        }

                        @Override
                        public InetSocketAddress receive(ByteBuffer destination) throws IOException {
                            return endpoint.receive(destination);
                        }

                        @Override
                        public void close() {
                            closed.set(true);
                            endpoint.close();
                        }
                    };
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTcp(InetSocketAddress remote, Duration timeout)
                        throws IOException {
                    return delegate.connectTcp(remote, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamConnection connectTls(InetSocketAddress remote, String name,
                                                                                Duration timeout) throws IOException {
                    return delegate.connectTls(remote, name, timeout);
                }

                @Override
                public com.github.auties00.parley.net.StreamListener listenTcp(InetSocketAddress local) throws IOException {
                    return delegate.listenTcp(local);
                }

                @Override
                public List<com.github.auties00.parley.net.NetworkInterfaceAddress> interfaceAddresses() throws IOException {
                    return delegate.interfaceAddresses();
                }

                @Override
                public java.util.concurrent.ThreadFactory threadFactory() {
                    var threads = delegate.threadFactory();
                    return task -> refuse.get() ? null : threads.newThread(task);
                }
            };
            var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), refusing,
                    MonotonicClock.system(), TIMEOUT);
            try {
                refuse.set(true);
                assertThrows(IllegalStateException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
                assertEquals(server.udpAddress(), client.serverAddress());
                assertEquals(2, endpoints.size());
                assertTrue(endpoints.get(1).get(), "the refused replacement is closed");
                assertFalse(endpoints.get(0).get(), "the first link stays open");
            } finally {
                client.close();
            }
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!endpoints.get(0).get() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(endpoints.get(0).get(), "the first link is closed with the client");
        }
    }

    @Test
    @DisplayName("sends EVEN-PORT and reports the RESERVATION-TOKEN, then allocates with the token")
    void evenPort() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReserveNextPort(true), TIMEOUT);
            var request = server.lastAllocate().orElseThrow();
            assertTrue(request.attribute(StunAttribute.EvenPort.class).orElseThrow().reserveNext());
            var token = allocation.reservationToken().orElseThrow();
            assertEquals(new TurnReservationToken(0x0102030405060708L), token);
            assertArrayEquals(new byte[]{1, 2, 3, 4, 5, 6, 7, 8}, token.toByteArray());
            assertEquals(token, TurnReservationToken.of(token.toByteArray()));
            // the options hold the token in the form the allocation reports it and the wither takes it
            var claim = TurnAllocationOptions.IPV4.withReservationToken(token);
            assertEquals(allocation.reservationToken(), claim.reservationToken());
            try (var second = connect(TurnTransport.UDP)) {
                second.allocate(claim, TIMEOUT);
                assertEquals(0x0102030405060708L, server.lastAllocate().orElseThrow()
                        .attribute(StunAttribute.ReservationToken.class).orElseThrow().token());
            }
        }
        assertThrows(IllegalArgumentException.class, () -> TurnReservationToken.of(new byte[4]));
        assertThrows(IllegalArgumentException.class, () -> new TurnAllocationOptions(
                com.github.auties00.parley.stun.StunAddressFamily.IPV4, false, java.util.Optional.empty(), false, true,
                false, java.util.Optional.of(new TurnReservationToken(1)), java.util.Optional.empty()));
    }

    @Test
    @DisplayName("claims an IPv6 reservation without REQUESTED-ADDRESS-FAMILY, which a server rejects with 400 (RFC 8656 7.2)")
    void ipv6ReservationToken() throws Exception {
        assumeTrue(ipv6LoopbackAvailable());
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV6.withReserveNextPort(true), TIMEOUT);
            assertTrue(server.lastAllocate().orElseThrow().has(StunAttribute.RequestedAddressFamily.class));
            var token = allocation.reservationToken().orElseThrow();
            try (var second = connect(TurnTransport.UDP)) {
                var claimed = second.allocate(TurnAllocationOptions.IPV6.withReservationToken(token), TIMEOUT);
                var request = server.lastAllocate().orElseThrow();
                assertTrue(request.has(StunAttribute.ReservationToken.class));
                assertFalse(request.has(StunAttribute.RequestedAddressFamily.class));
                assertEquals(StunAddressFamily.IPV6, StunAddressFamily.of(claimed.relayedAddress().getAddress()));
            }
        }
    }

    @Test
    @DisplayName("binds a channel with a timeout too long to count instead of overflowing its deadline")
    void bindChannelForever() throws Exception {
        var forever = java.time.temporal.ChronoUnit.FOREVER.getDuration();
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            var channel = allocation.bindChannel(peerAddress(), forever);
            assertTrue(channel >= 0x4000 && channel <= 0x4FFF);
            assertEquals(channel, allocation.bindChannel(peerAddress(), forever));
        }
    }

    @Test
    @DisplayName("binds one channel for concurrent bindChannel calls of one peer, which the server would refuse twice")
    void concurrentBindings() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            // the server holds its answers, so every call overlaps the first ChannelBind
            server.silent(true);
            var results = new java.util.concurrent.ConcurrentLinkedQueue<Object>();
            var callers = new ArrayList<Thread>();
            for (var index = 0; index < 4; index++) {
                callers.add(Thread.ofVirtual().start(() -> {
                    try {
                        results.add(allocation.bindChannel(peerAddress(), Duration.ofSeconds(10)));
                    } catch (Exception exception) {
                        results.add(exception);
                    }
                }));
            }
            Thread.sleep(300);
            server.silent(false);
            for (var caller : callers) {
                caller.join();
            }
            assertEquals(List.of(0x4000, 0x4000, 0x4000, 0x4000), List.copyOf(results));
            assertEquals(OptionalInt.of(0x4000), allocation.channel(peerAddress()));
        }
    }

    @Test
    @DisplayName("binds a peer whose binding timed out to the same channel number on the next call")
    void failedBindingKeepsNumber() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            server.silent(true);
            assertThrows(IOException.class, () -> allocation.bindChannel(peerAddress(), Duration.ofMillis(300)));
            server.silent(false);
            assertEquals(0x4000, allocation.bindChannel(peerAddress(), TIMEOUT));
        }
    }

    @Test
    @DisplayName("carries DONT-FRAGMENT on Send indications only when the allocation accepted it")
    void dontFragmentIndications() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withDontFragment(true), TIMEOUT);
            assertTrue(allocation.dontFragment());
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            allocation.send(ByteBuffer.wrap(new byte[]{1}), peerAddress());
            receiveOnPeer(peer);
            assertEquals(1, server.dontFragmentIndications());
        }
        server.rejectDontFragment(true);
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withDontFragment(true), TIMEOUT);
            assertFalse(allocation.dontFragment());
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            allocation.send(ByteBuffer.wrap(new byte[]{1}), peerAddress());
            receiveOnPeer(peer);
            assertEquals(1, server.dontFragmentIndications());
        }
    }

    @Test
    @DisplayName("connects through the system stack and clock without naming them")
    void connectWithDefaults() throws Exception {
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), TIMEOUT)) {
            assertTrue(client.allocate(TurnAllocationOptions.IPV4, TIMEOUT).isActive());
        }
    }

    private static boolean ipv6LoopbackAvailable() {
        try (var channel = DatagramChannel.open()) {
            channel.bind(new InetSocketAddress(InetAddress.ofLiteral("::1"), 0));
            return true;
        } catch (IOException | UnsupportedOperationException exception) {
            return false;
        }
    }

    private static List<Byte> toList(byte[] bytes) {
        assertNotNull(bytes);
        var list = new java.util.ArrayList<Byte>();
        for (var value : bytes) {
            list.add(value);
        }
        return list;
    }

    @Test
    @DisplayName("asks for IPv4 and IPv6 relayed addresses in one dual-stack Allocate and relays to a peer of each family")
    void dualStackAllocation() throws Exception {
        assumeTrue(ipv6LoopbackAvailable());
        try (var client = connect(TurnTransport.UDP);
             var peer6 = DatagramChannel.open().bind(new InetSocketAddress(InetAddress.ofLiteral("::1"), 0))) {
            var received = new LinkedBlockingQueue<InetSocketAddress>();
            var allocation = client.allocate(TurnAllocationOptions.DUAL_STACK
                    .withReceiver((source, data, arrival) -> received.add(source)), TIMEOUT);
            var request = server.lastAllocate().orElseThrow();
            assertEquals(StunAddressFamily.IPV6,
                    request.attribute(StunAttribute.AdditionalAddressFamily.class).orElseThrow().family());
            assertFalse(request.has(StunAttribute.RequestedAddressFamily.class));
            assertEquals(2, allocation.relayedAddresses().size());
            assertFalse(allocation.relayedAddress().getAddress() instanceof Inet6Address);
            assertTrue(allocation.relayedAddresses().get(1).getAddress() instanceof Inet6Address);
            assertEquals(allocation.relayedAddresses().get(1), allocation.relayedAddress(StunAddressFamily.IPV6).orElseThrow());
            assertTrue(allocation.addressError().isEmpty());
            var peer6Address = (InetSocketAddress) peer6.getLocalAddress();
            allocation.createPermissions(List.of(peerAddress().getAddress(), peer6Address.getAddress()), TIMEOUT);
            allocation.send(ByteBuffer.wrap(new byte[]{6}), peer6Address);
            var relayedSource = (InetSocketAddress) peer6.receive(ByteBuffer.allocate(16));
            assertEquals(allocation.relayedAddresses().get(1), relayedSource);
            peer6.send(ByteBuffer.wrap(new byte[]{7}), relayedSource);
            assertEquals(peer6Address, received.poll(5, TimeUnit.SECONDS));
            peer.send(ByteBuffer.wrap(new byte[]{8}), allocation.relayedAddress());
            assertEquals(peerAddress(), received.poll(5, TimeUnit.SECONDS));
        }
    }

    @Test
    @DisplayName("keeps the IPv4 relay and reports ADDRESS-ERROR-CODE when the server refuses the IPv6 half")
    void dualStackRefused() throws Exception {
        server.dualStack(TestTurnServer.DualStack.REFUSE_IPV6);
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.DUAL_STACK, TIMEOUT);
            assertEquals(List.of(allocation.relayedAddress()), allocation.relayedAddresses());
            var error = allocation.addressError().orElseThrow();
            assertEquals(StunAddressFamily.IPV6, error.family());
            assertEquals(StunAttribute.ErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED, error.code());
            assertTrue(allocation.relayedAddress(StunAddressFamily.IPV6).isEmpty());
        }
    }

    @Test
    @DisplayName("grants IPv4 only, without an address error, when the server ignores ADDITIONAL-ADDRESS-FAMILY")
    void dualStackIgnored() throws Exception {
        server.dualStack(TestTurnServer.DualStack.IGNORE);
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.DUAL_STACK, TIMEOUT);
            assertEquals(1, allocation.relayedAddresses().size());
            assertTrue(allocation.addressError().isEmpty());
        }
    }

    @Test
    @DisplayName("fails a dual-stack Allocate the server refuses outright with its 440")
    void dualStackRefusedOutright() throws Exception {
        server.dualStack(TestTurnServer.DualStack.REFUSE_IPV4);
        try (var client = connect(TurnTransport.UDP)) {
            var failure = assertThrows(TurnException.class, () -> client.allocate(TurnAllocationOptions.DUAL_STACK, TIMEOUT));
            assertEquals(OptionalInt.of(StunAttribute.ErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED), failure.errorCode());
        }
    }

    @Test
    @DisplayName("grants the allocation when the server's relay bind fails once, and records the failure")
    void relayBindRetried() throws Exception {
        server.failRelayBinds(StunAddressFamily.IPV4, 1);
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            assertFalse(allocation.relayedAddress().getAddress() instanceof Inet6Address);
        }
        assertEquals(1, server.relayFailures().size());
    }

    @Test
    @DisplayName("fails with 508 Insufficient Capacity naming the cause, not 440, when no relay can be bound")
    void relayBindExhausted() throws Exception {
        server.failRelayBinds(StunAddressFamily.IPV4, Integer.MAX_VALUE);
        try (var client = connect(TurnTransport.UDP)) {
            var failure = assertThrows(TurnException.class, () -> client.allocate(TurnAllocationOptions.IPV4, TIMEOUT));
            assertEquals(OptionalInt.of(508), failure.errorCode()); // RFC 8656 section 6.4: Insufficient Capacity
            assertTrue(failure.getMessage().contains("BindException"), failure.getMessage());
        }
        assertEquals(3, server.relayFailures().size());
    }

    @Test
    @DisplayName("keeps the IPv4 relay and reports ADDRESS-ERROR-CODE 508 when the IPv6 relay cannot be bound")
    void dualStackRelayBindExhausted() throws Exception {
        assumeTrue(ipv6LoopbackAvailable());
        server.failRelayBinds(StunAddressFamily.IPV6, Integer.MAX_VALUE);
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.DUAL_STACK, TIMEOUT);
            assertEquals(List.of(allocation.relayedAddress()), allocation.relayedAddresses());
            var error = allocation.addressError().orElseThrow();
            assertEquals(StunAddressFamily.IPV6, error.family());
            assertEquals(508, error.code());
        }
    }

    @Test
    @DisplayName("each copy method sets the flag or value it is named after, and clears what conflicts with it")
    void copyMethods() {
        var plain = TurnAllocationOptions.IPV4;
        assertFalse(plain.withEvenPort(false).evenPort());
        assertTrue(plain.withEvenPort(true).evenPort());
        assertFalse(plain.withEvenPort(true).reserveNextPort());
        var reserving = plain.withReserveNextPort(true);
        assertTrue(reserving.evenPort());
        assertTrue(reserving.reserveNextPort());
        assertFalse(reserving.withEvenPort(false).evenPort());
        assertFalse(reserving.withEvenPort(false).reserveNextPort());
        assertTrue(reserving.withReserveNextPort(false).evenPort());
        assertFalse(reserving.withReserveNextPort(false).reserveNextPort());
        var token = new TurnReservationToken(7);
        assertTrue(plain.withReservationToken(token).withEvenPort(false).reservationToken().isPresent());
        assertTrue(plain.withReservationToken(token).withEvenPort(true).reservationToken().isEmpty());
        assertTrue(plain.withReservationToken(token).withoutReservationToken().reservationToken().isEmpty());
        assertEquals(Optional.of(Duration.ofMinutes(20)), plain.withLifetime(Duration.ofMinutes(20)).lifetime());
        assertTrue(plain.withLifetime(Duration.ofMinutes(20)).withoutLifetime().lifetime().isEmpty());
        assertThrows(IllegalArgumentException.class, () -> plain.withLifetime(Duration.ZERO));
        assertEquals(StunAddressFamily.IPV6, plain.withFamily(StunAddressFamily.IPV6).family());
        assertFalse(TurnAllocationOptions.DUAL_STACK.withFamily(StunAddressFamily.IPV6).dualStack());
        assertTrue(TurnAllocationOptions.DUAL_STACK.withFamily(StunAddressFamily.IPV4).dualStack());
        var receiving = plain.withReceiver((source, data, arrival) -> {
        });
        assertTrue(receiving.receiver().isPresent());
        assertTrue(receiving.withoutReceiver().receiver().isEmpty());
    }

    @Test
    @DisplayName("validates dual-stack options: IPv4 first, no port reservation")
    void dualStackOptions() {
        assertThrows(IllegalArgumentException.class, () -> new TurnAllocationOptions(StunAddressFamily.IPV6, true,
                Optional.empty(), false, false, false, Optional.empty(), Optional.empty()));
        assertThrows(IllegalArgumentException.class, () -> new TurnAllocationOptions(StunAddressFamily.IPV4, true,
                Optional.empty(), false, false, false, Optional.of(new TurnReservationToken(1)), Optional.empty()));
        assertThrows(IllegalArgumentException.class, () -> new TurnAllocationOptions(StunAddressFamily.IPV4, true,
                Optional.empty(), false, true, true, Optional.empty(), Optional.empty()));
        assertEquals(StunAddressFamily.IPV4, TurnAllocationOptions.IPV6.withDualStack(true).family());
        assertFalse(TurnAllocationOptions.DUAL_STACK.withReserveNextPort(true).dualStack());
        assertTrue(TurnAllocationOptions.DUAL_STACK.withEvenPort(true).dualStack());
        assertTrue(TurnAllocationOptions.DUAL_STACK.withEvenPort(false).dualStack());
        assertFalse(TurnAllocationOptions.DUAL_STACK.withReservationToken(new TurnReservationToken(0)).dualStack());
        assertFalse(TurnAllocationOptions.DUAL_STACK.withDualStack(false).dualStack());
    }

    @ParameterizedTest
    @EnumSource(value = TurnTransport.class, names = {"TCP", "TLS"})
    @DisplayName("reports a datagram relayed over a stream to the accounting passed with it, without and with a channel")
    void accountedSend(TurnTransport transport) throws Exception {
        try (var client = connect(transport)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            var written = new LinkedBlockingQueue<Integer>();
            var accounting = new com.github.auties00.parley.framing.FrameWriter.Accounting() {
                @Override
                public void written(int bytes) {
                    written.add(bytes);
                }

                @Override
                public void discarded(int bytes) {
                    written.add(-bytes);
                }
            };
            allocation.send(ByteBuffer.wrap(new byte[]{1, 2, 3}), peerAddress(), accounting);
            assertEquals(3, written.poll(5, TimeUnit.SECONDS));
            allocation.bindChannel(peerAddress(), TIMEOUT);
            allocation.send(ByteBuffer.wrap(new byte[]{4, 5, 6, 7, 8}), peerAddress(), accounting);
            assertEquals(5, written.poll(5, TimeUnit.SECONDS));
            allocation.send(ByteBuffer.wrap(new byte[]{9}), peerAddress());
            assertArrayEquals(new byte[]{1, 2, 3}, receiveOnPeer(peer));
            assertArrayEquals(new byte[]{4, 5, 6, 7, 8}, receiveOnPeer(peer));
            assertArrayEquals(new byte[]{9}, receiveOnPeer(peer));
            assertTrue(written.isEmpty(), "a send without accounting was reported");
        }
    }

    @ParameterizedTest
    @EnumSource(TurnTransport.class)
    @DisplayName("counts an ICMP error in a Data indication and delivers nothing to the receiver")
    void icmpIndication(TurnTransport transport) throws Exception {
        try (var client = connect(transport)) {
            var received = new LinkedBlockingQueue<byte[]>();
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) -> {
                var bytes = new byte[data.remaining()];
                data.get(bytes);
                received.add(bytes);
            }), TIMEOUT);
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            server.sendIcmp(peerAddress(), 3, 4, 1280);
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (allocation.icmpErrorsReceived() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertEquals(1, allocation.icmpErrorsReceived());
            assertEquals(new TurnIcmpError(peerAddress(), 3, 4, 1280), allocation.lastIcmpError().orElseThrow());
            peer.send(ByteBuffer.wrap(new byte[]{9}), allocation.relayedAddress());
            assertEquals(1, received.poll(5, TimeUnit.SECONDS).length);
            assertTrue(received.isEmpty());
        }
    }

    @Test
    @DisplayName("drops a permission and its channel the server refuses with 403 at refresh, and keeps the other peers'")
    void refusedRefresh() throws Exception {
        var timers = new TurnTimers(Duration.ofSeconds(60), Duration.ofMillis(150), Duration.ofMillis(200), Duration.ofSeconds(1));
        try (var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack, MonotonicClock.system(), TIMEOUT, timers);
             var other = secondLoopback()) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            var otherAddress = (InetSocketAddress) other.getLocalAddress();
            allocation.createPermissions(List.of(peerAddress().getAddress(), otherAddress.getAddress()), TIMEOUT);
            assertEquals(OptionalInt.of(0x4000), OptionalInt.of(allocation.bindChannel(otherAddress, TIMEOUT)));
            server.forbid(otherAddress.getAddress());
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while ((allocation.hasPermission(otherAddress.getAddress()) || allocation.channel(otherAddress).isPresent())
                    && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertFalse(allocation.hasPermission(otherAddress.getAddress()));
            assertTrue(allocation.channel(otherAddress).isEmpty());
            assertTrue(allocation.hasPermission(peerAddress().getAddress()), "the other peer keeps its permission");
            var before = server.permissionRequests();
            deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (server.permissionRequests() < before + 2 && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(server.permissionRequests() >= before + 2, "the remaining permission is still refreshed");
            assertTrue(allocation.isActive());
        }
    }

    /// {@return a socket on `127.0.0.2`, a second loopback address, skipping the test where it is not configured}
    private static DatagramChannel secondLoopback() throws IOException {
        var channel = DatagramChannel.open();
        try {
            return channel.bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.2"), 0));
        } catch (IOException exception) {
            channel.close();
            assumeTrue(false, "127.0.0.2 is not a loopback address here");
            throw exception;
        }
    }

    @Test
    @DisplayName("survives a server that answers every request with random bytes, timing out cleanly")
    void garbageServer() throws Exception {
        try (var fake = DatagramChannel.open().bind(new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 0))) {
            var fakeAddress = (InetSocketAddress) fake.getLocalAddress();
            var answering = Thread.ofVirtual().start(() -> {
                var random = FuzzInputs.random(7);
                var buffer = ByteBuffer.allocate(2048);
                try {
                    while (true) {
                        buffer.clear();
                        var source = fake.receive(buffer);
                        for (var index = 0; index < 50; index++) {
                            var garbage = new byte[random.nextInt(200)];
                            random.nextBytes(garbage);
                            if (garbage.length > 20 && index % 2 == 0) {
                                garbage[0] = (byte) (garbage[0] & 0x3F);
                                garbage[4] = 0x21;
                                garbage[5] = 0x12;
                                garbage[6] = (byte) 0xA4;
                                garbage[7] = 0x42;
                                garbage[2] = 0;
                                garbage[3] = (byte) ((garbage.length - 20) & ~3);
                            } else if (garbage.length > 4 && index % 5 == 0) {
                                garbage[0] = 0x40;
                            }
                            fake.send(ByteBuffer.wrap(garbage), source);
                        }
                    }
                } catch (IOException _) {
                    // Closed.
                }
            });
            var turn = new TurnServer("127.0.0.1", fakeAddress.getPort(), TurnTransport.UDP);
            try (var client = TurnClient.connect(turn, server.credentials(), stack, MonotonicClock.system(), TIMEOUT)) {
                assertThrows(IOException.class, () -> client.allocate(TurnAllocationOptions.IPV4, Duration.ofSeconds(2)));
                assertTrue(client.allocation().isEmpty());
            }
            fake.close();
            answering.join(Duration.ofSeconds(5));
        }
    }

    @Test
    @DisplayName("refuses a datagram too long for a TURN message with an IOException instead of a corrupt frame")
    void oversizedDatagram() throws Exception {
        try (var client = connect(TurnTransport.TCP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            assertThrows(IOException.class, () -> allocation.send(ByteBuffer.allocate(TurnAllocation.MAX_DATA + 1), peerAddress()));
            allocation.bindChannel(peerAddress(), TIMEOUT);
            assertThrows(IOException.class, () -> allocation.send(ByteBuffer.allocate(0x10000), peerAddress()));
            allocation.send(ByteBuffer.wrap(new byte[]{5}), peerAddress());
            assertEquals(1, receiveOnPeer(peer).length);
            assertTrue(allocation.isActive());
        }
    }

    @Test
    @DisplayName("a refresh timer that saw the allocation active ends at once when it is marked failed before it waits")
    void refreshTimerSeesFailureBeforeWaiting() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            var lockField = TurnAllocation.class.getDeclaredField("lock");
            lockField.setAccessible(true);
            var lock = (java.util.concurrent.locks.ReentrantLock) lockField.get(allocation);
            var activeField = TurnAllocation.class.getDeclaredField("active");
            activeField.setAccessible(true);
            Thread timer;
            lock.lock();
            try {
                // The timer checks the mark, then queues for the lock the test holds; the mark then turns false
                // without a waiter to signal, the interleaving in which a failure lands between check and wait.
                timer = Thread.ofVirtual().start(allocation::refreshLoop);
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while (!lock.hasQueuedThread(timer)) {
                    assertTrue(System.nanoTime() < deadline, "the timer never reached the lock");
                    Thread.sleep(1);
                }
                activeField.setBoolean(allocation, false);
            } finally {
                lock.unlock();
            }
            timer.join(Duration.ofSeconds(2));
            var alive = timer.isAlive();
            allocation.markFailed();
            timer.join(TIMEOUT);
            assertFalse(alive, "the refresh timer waited out its interval after the allocation failed");
        }
    }

    @Test
    @DisplayName("drops its long-term key from the HMAC cache when it closes")
    void closeForgetsKey() throws Exception {
        var client = connect(TurnTransport.UDP);
        com.github.auties00.parley.stun.StunKey key;
        try {
            client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            var field = TurnClient.class.getDeclaredField("key");
            field.setAccessible(true);
            key = (com.github.auties00.parley.stun.StunKey) field.get(client);
            assertTrue(com.github.auties00.parley.stun.StunKeyProbe.holdsMacState(key));
        } finally {
            client.close();
        }
        assertFalse(com.github.auties00.parley.stun.StunKeyProbe.holdsMacState(key),
                "a closed client left the HMAC state of its long-term key");
    }

    @Test
    @DisplayName("hands Data indications to the receiver as writable slices of the read buffer, checking a FINGERPRINT")
    void dataIndicationInPlace() throws Exception {
        try (var client = connect(TurnTransport.UDP)) {
            var received = new LinkedBlockingQueue<byte[]>();
            var writable = new LinkedBlockingQueue<Boolean>();
            var allocation = client.allocate(TurnAllocationOptions.IPV4.withReceiver((source, data, arrival) -> {
                writable.add(data.hasArray() && !data.isReadOnly());
                var bytes = new byte[data.remaining()];
                data.get(bytes);
                received.add(bytes);
            }), TIMEOUT);
            allocation.createPermission(peerAddress().getAddress(), TIMEOUT);
            peer.send(ByteBuffer.wrap(new byte[]{9, 8, 7}), allocation.relayedAddress());
            assertEquals(List.of((byte) 9, (byte) 8, (byte) 7), toList(received.poll(5, TimeUnit.SECONDS)));
            assertEquals(Boolean.TRUE, writable.poll(), "a relayed datagram reached the receiver read-only");

            var source = new InetSocketAddress(InetAddress.ofLiteral("127.0.0.1"), 4444);
            var encoded = StunMessage.indication(StunMethod.DATA, List.of(new StunAttribute.XorPeerAddress(source),
                    new StunAttribute.Data(ByteBuffer.wrap(new byte[]{1, 2})))).encode(true);
            var signed = ByteBuffer.allocate(encoded.remaining()).put(encoded).flip();
            var corrupt = ByteBuffer.allocate(signed.remaining()).put(signed.duplicate()).flip();
            corrupt.put(corrupt.limit() - 1, (byte) (corrupt.get(corrupt.limit() - 1) ^ 1));
            assertTrue(allocation.onDataIndication(signed, 0));
            assertEquals(List.of((byte) 1, (byte) 2), toList(received.poll(5, TimeUnit.SECONDS)));
            assertEquals(Boolean.TRUE, writable.poll());
            assertTrue(allocation.onDataIndication(corrupt, 0));
            assertEquals(null, received.poll(200, TimeUnit.MILLISECONDS), "a bad FINGERPRINT was delivered");

            var withSoftware = StunMessage.indication(StunMethod.DATA, List.of(new StunAttribute.XorPeerAddress(source),
                    new StunAttribute.Software("relay"), new StunAttribute.Data(ByteBuffer.wrap(new byte[]{3}))))
                    .encode(false);
            assertFalse(allocation.onDataIndication(ByteBuffer.allocate(withSoftware.remaining()).put(withSoftware)
                    .flip(), 0), "an attribute the fast path does not read must leave the message to the decoder");
        }
    }
}
