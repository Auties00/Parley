package com.github.auties00.parley.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.github.auties00.parley.ice.IceTestPeers.loopback;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The shared UDP and ICE-TCP ports against hostile and failing conditions, over real loopback sockets: requests that
/// name an agent without proving anything, connection floods, and a reading thread that is interrupted or loses its
/// socket.
@DisplayName("ICE muxes under attack and failure")
@Timeout(60)
class IceMuxHardeningTest {
    private static final NetworkStack STACK = NetworkStack.system(Thread.ofVirtual().name("mux-hardening-", 0).factory());

    /// {@return an unsigned Binding request naming `username`}
    private static byte[] request(String username) {
        var encoded = StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.Username(username))).encode(true);
        var bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        return bytes;
    }

    /// {@return the source of the next datagram the share receives, or `null` after `timeout`}
    private static InetSocketAddress receive(IceUdpMux.Share share, Duration timeout) throws Exception {
        var received = new java.util.concurrent.atomic.AtomicReference<InetSocketAddress>();
        var reader = Thread.ofVirtual().start(() -> {
            try {
                received.set(share.receive(ByteBuffer.allocate(2048)));
            } catch (IOException exception) {
                // closed while waiting
            }
        });
        reader.join(timeout);
        reader.interrupt();
        reader.join();
        return received.get();
    }

    private static void send(DatagramSocket socket, byte[] datagram, InetSocketAddress to) throws IOException {
        socket.send(new DatagramPacket(datagram, datagram.length, to));
    }

    @Test
    @DisplayName("a request naming an agent routes to it but binds no source until the agent confirms one")
    void unauthenticatedRequestsBindNothing() throws Exception {
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0));
             var peer = new DatagramSocket(new InetSocketAddress(loopback(), 0))) {
            var share = mux.share(loopback(), "victimfrag");
            var port = mux.localAddress();
            var others = new ArrayList<DatagramSocket>();
            try {
                for (var index = 0; index < 200; index++) {
                    var other = new DatagramSocket(new InetSocketAddress(loopback(), 0));
                    others.add(other);
                    send(other, request("victimfrag:x"), port);
                }
                for (var index = 0; index < 200; index++) {
                    assertNotNull(receive(share, Duration.ofSeconds(2)), "the request reaches the agent it names");
                }
            } finally {
                others.forEach(DatagramSocket::close);
            }
            assertEquals(0, mux.boundRemotes(), "an unauthenticated request binds no address");
            send(peer, new byte[]{0x16, (byte) 0xFE, (byte) 0xFD, 0, 0}, port);
            assertNull(receive(share, Duration.ofMillis(300)), "media from an unconfirmed address is not routed");
            share.confirm(new InetSocketAddress(loopback(), peer.getLocalPort()));
            send(peer, new byte[]{0x16, (byte) 0xFE, (byte) 0xFD, 0, 0}, port);
            assertNotNull(receive(share, Duration.ofSeconds(2)), "media from a confirmed address is routed");
            share.close();
            assertEquals(0, mux.boundRemotes(), "closing a share releases its bindings");
        }
    }

    @Test
    @DisplayName("an address one agent confirmed stays with it when a request naming another agent comes from it")
    void noRouteHijack() throws Exception {
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0));
             var victimPeer = new DatagramSocket(new InetSocketAddress(loopback(), 0))) {
            var victim = mux.share(loopback(), "victimfrag");
            var attacker = mux.share(loopback(), "attackfrag");
            var victimPeerAddress = new InetSocketAddress(loopback(), victimPeer.getLocalPort());
            victim.confirm(victimPeerAddress);
            // the attacker's request, as if spoofed from the victim's peer, names the attacker's own agent; that
            // agent holds its own password, so it may even authenticate the request
            send(victimPeer, request("attackfrag:x"), mux.localAddress());
            assertNotNull(receive(attacker, Duration.ofSeconds(2)));
            attacker.confirm(victimPeerAddress);
            send(victimPeer, new byte[]{0x17, (byte) 0xFE, (byte) 0xFD, 1, 2, 3}, mux.localAddress());
            assertNotNull(receive(victim, Duration.ofSeconds(2)), "the victim's media still reaches the victim");
            assertNull(receive(attacker, Duration.ofMillis(300)), "and never the attacker");
        }
    }

    @Test
    @DisplayName("a share that confirms an address either gets its datagrams or is told another share holds it")
    void confirmReportsTheRoute() throws Exception {
        var random = com.github.auties00.parley.fuzz.FuzzInputs.random(0x40_1CEL);
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0))) {
            var shares = new IceUdpMux.Share[6];
            for (var index = 0; index < shares.length; index++) {
                shares[index] = mux.share(loopback(), "frag" + index);
            }
            var remotes = new InetSocketAddress[4];
            var holders = new IceUdpMux.Share[remotes.length];
            for (var index = 0; index < remotes.length; index++) {
                remotes[index] = new InetSocketAddress(loopback(), 41_000 + index);
            }
            var next = shares.length;
            var rounds = com.github.auties00.parley.fuzz.FuzzInputs.iterations(4000);
            for (var round = 0; round < rounds; round++) {
                var index = random.nextInt(shares.length);
                var at = random.nextInt(remotes.length);
                if (random.nextInt(16) == 0) {
                    shares[index].close();
                    for (var held = 0; held < holders.length; held++) {
                        if (holders[held] == shares[index]) {
                            holders[held] = null;
                        }
                    }
                    shares[index] = mux.share(loopback(), "frag" + next++);
                    continue;
                }
                if (shares[index].confirm(remotes[at])) {
                    holders[at] = shares[index];
                } else {
                    assertNotNull(holders[at], "a refused address is held by another share");
                    assertTrue(holders[at] != shares[index], "a share is never refused an address it holds");
                }
                var unrouted = mux.unroutedDatagrams();
                var datagram = datagram(round, 1 + round % 200);
                mux.deliver(ByteBuffer.wrap(datagram), remotes[at]);
                if (holders[at] == null) {
                    assertEquals(unrouted + 1, mux.unroutedDatagrams(), "an address nobody holds routes nowhere");
                    continue;
                }
                assertEquals(unrouted, mux.unroutedDatagrams());
                // the datagram is queued before deliver returns, so a wrong route would leave the holder waiting
                var lent = holders[at].lend();
                assertEquals(ByteBuffer.wrap(datagram), lent.packet(), "the holder receives the datagram");
                holders[at].giveBack(lent);
            }
        }
    }

    @Test
    @DisplayName("lends each queued datagram in place, intact until given back, oversized ones included")
    void lendsDatagramsInPlace() throws Exception {
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0))) {
            var share = mux.share(loopback(), "frag");
            var remote = new InetSocketAddress(loopback(), 40_000);
            share.confirm(remote);
            for (var round = 0; round < 3 * 4096; round++) {
                var length = round % 97 == 0 ? 3000 : 1 + round % 1500;
                var first = datagram(round, length);
                var second = datagram(round + 1, 1 + (round * 7) % 1500);
                mux.deliver(ByteBuffer.wrap(first), remote);
                mux.deliver(ByteBuffer.wrap(second), remote);
                var lentFirst = share.lend();
                var lentSecond = share.lend();
                // the second datagram is copied while the first is lent, so it must not reuse the first's slot
                assertEquals(remote, lentFirst.source());
                assertEquals(ByteBuffer.wrap(first), lentFirst.packet());
                assertEquals(ByteBuffer.wrap(second), lentSecond.packet());
                share.giveBack(lentFirst);
                share.giveBack(lentSecond);
            }
            mux.deliver(ByteBuffer.wrap(datagram(1, 1200)), remote);
            var copy = ByteBuffer.allocate(2048);
            assertEquals(remote, share.receive(copy));
            assertEquals(ByteBuffer.wrap(datagram(1, 1200)), copy.flip());
        }
    }

    /// {@return a non-STUN datagram of `length` bytes whose content depends on `seed`}
    private static byte[] datagram(int seed, int length) {
        var bytes = new byte[length];
        for (var index = 0; index < length; index++) {
            bytes[index] = (byte) (seed * 31 + index);
        }
        bytes[0] = (byte) 0x80;
        return bytes;
    }

    @Test
    @DisplayName("a share keeps at most MAX_REMOTES_PER_SHARE bound addresses, the most recently confirmed")
    void boundedBindings() throws Exception {
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0))) {
            var share = mux.share(loopback(), "frag");
            for (var port = 1; port <= 1000; port++) {
                share.confirm(new InetSocketAddress(loopback(), port));
            }
            assertEquals(IceUdpMux.MAX_REMOTES_PER_SHARE, mux.boundRemotes());
        }
    }

    @Test
    @DisplayName("closing a share leaves its transactions to expire instead of scanning every agent's routes")
    void transactionsExpireOnTheirOwn() throws Exception {
        try (var mux = IceUdpMux.open(STACK, new InetSocketAddress(loopback(), 0))) {
            var remote = new InetSocketAddress(loopback(), 9);
            var shares = new ArrayList<IceUdpMux.Share>();
            for (var index = 0; index < 50; index++) {
                var share = mux.share(loopback(), "frag" + index);
                shares.add(share);
                for (var request = 0; request < 12; request++) {
                    share.send(ByteBuffer.wrap(request("remote:frag" + index)), remote);
                }
            }
            assertEquals(600, mux.routedTransactions());
            shares.forEach(IceUdpMux.Share::close);
            assertEquals(600, mux.routedTransactions(), "a closed share's transactions route nothing and expire later");
        }
    }

    /// A stack whose UDP endpoints fail every receive once `failing` is set, as a custom stack's transient or
    /// permanent errors would.
    private static final class FailingStack implements NetworkStack {
        private final AtomicBoolean failing = new AtomicBoolean();
        private final List<Thread> threads = new CopyOnWriteArrayList<>();
        private final ThreadFactory factory = task -> {
            var thread = Thread.ofVirtual().unstarted(task);
            threads.add(thread);
            return thread;
        };

        @Override
        public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
            var endpoint = STACK.bindUdp(local);
            return new DatagramEndpoint() {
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
                    if (failing.get()) {
                        throw new IOException("the stack failed");
                    }
                    return endpoint.receive(destination);
                }

                @Override
                public void close() {
                    endpoint.close();
                }
            };
        }

        @Override
        public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
            return STACK.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
                throws IOException {
            return STACK.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(InetSocketAddress local) throws IOException {
            return STACK.listenTcp(local);
        }

        @Override
        public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
            return STACK.interfaceAddresses();
        }

        @Override
        public ThreadFactory threadFactory() {
            return factory;
        }
    }

    @Test
    @DisplayName("the mux reads on after its reading thread is interrupted")
    void survivesInterrupt() throws Exception {
        var stack = new FailingStack();
        try (var mux = IceUdpMux.open(stack, new InetSocketAddress(loopback(), 0));
             var peer = new DatagramSocket(new InetSocketAddress(loopback(), 0))) {
            var reader = stack.threads.getFirst();
            Thread.sleep(100);
            reader.interrupt();
            Thread.sleep(200);
            assertTrue(reader.isAlive(), "the reading thread survives the interrupt");
            var share = mux.share(loopback(), "frag");
            send(peer, request("frag:x"), mux.localAddress());
            assertNotNull(receive(share, Duration.ofSeconds(5)), "the share still receives");
        }
    }

    @Test
    @DisplayName("a mux whose socket keeps failing closes itself, so its agents see their shares close")
    void closesOnLostSocket() throws Exception {
        var stack = new FailingStack();
        try (var mux = IceUdpMux.open(stack, new InetSocketAddress(loopback(), 0));
             var peer = new DatagramSocket(new InetSocketAddress(loopback(), 0))) {
            var share = mux.share(loopback(), "frag");
            stack.failing.set(true);
            // the reader is blocked in a receive that started before the failure; one datagram ends it
            send(peer, request("frag:x"), mux.localAddress());
            var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
            while (mux.isOpen() && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertFalse(mux.isOpen(), "the mux gave its socket up");
            assertThrows(IOException.class, () -> mux.share(loopback(), "late"), "no share of a dead mux is made");
            assertFalse(share.isOpen());
            var drained = 0;
            while (true) {
                try {
                    share.receive(ByteBuffer.allocate(2048));
                    drained++;
                } catch (IOException closed) {
                    break;
                }
                assertTrue(drained < IceUdpMux.QUEUE_CAPACITY, "a closed share's receive fails");
            }
        }
    }

    /// A thread factory that counts the threads it made and the ones still alive.
    private static final class CountingFactory implements ThreadFactory {
        private final List<Thread> threads = new CopyOnWriteArrayList<>();

        @Override
        public Thread newThread(Runnable task) {
            var thread = Thread.ofVirtual().unstarted(task);
            threads.add(thread);
            return thread;
        }

        long alive() {
            return threads.stream().filter(Thread::isAlive).count();
        }
    }

    /// {@return whether the server closed `socket` within `timeout`: a read returns the end of the stream}
    private static boolean closedByServer(Socket socket, Duration timeout) throws IOException {
        socket.setSoTimeout((int) timeout.toMillis());
        try (InputStream input = socket.getInputStream()) {
            return input.read() < 0;
        } catch (SocketTimeoutException stillOpen) {
            return false;
        } catch (IOException reset) {
            return true;
        }
    }

    @Test
    @DisplayName("the ICE-TCP mux bounds the connections waiting for their first message, per address and in all")
    void boundedPendingConnections() throws Exception {
        var factory = new CountingFactory();
        var stack = NetworkStack.system(factory);
        try (var mux = IceTcpMux.open(stack, new InetSocketAddress(loopback(), 0), 6, 3)) {
            var sockets = new ArrayList<Socket>();
            try {
                for (var index = 0; index < 10; index++) {
                    sockets.add(new Socket(loopback(), mux.localAddress().getPort()));
                }
                var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
                while (mux.pendingConnections() != 3 && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                assertEquals(3, mux.pendingConnections(), "one address keeps at most three waiting");
                for (var index = 0; index < 7; index++) {
                    assertTrue(closedByServer(sockets.get(index), Duration.ofSeconds(5)),
                            "the oldest waiting connection " + index + " is closed");
                }
                for (var index = 7; index < 10; index++) {
                    assertFalse(closedByServer(sockets.get(index), Duration.ofMillis(200)),
                            "the newest connection " + index + " still waits");
                }
                Thread.sleep(200);
                // the accepting thread, the deadline thread and one reader per waiting connection
                assertTrue(factory.alive() <= 2 + 3, "threads alive: " + factory.alive());
            } finally {
                for (var socket : sockets) {
                    socket.close();
                }
            }
        }
        try (var mux = IceTcpMux.open(stack, new InetSocketAddress(loopback(), 0), 4, 100)) {
            var sockets = new ArrayList<Socket>();
            try {
                for (var index = 0; index < 10; index++) {
                    sockets.add(new Socket(loopback(), mux.localAddress().getPort()));
                }
                var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
                while (mux.pendingConnections() != 4 && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                assertEquals(4, mux.pendingConnections(), "at most four wait in all");
            } finally {
                for (var socket : sockets) {
                    socket.close();
                }
            }
        }
    }

    @Test
    @DisplayName("the ICE-TCP mux closes a connection whose first frame is longer than any binding request")
    void oversizedFirstFrame() throws Exception {
        try (var mux = IceTcpMux.open(STACK, new InetSocketAddress(loopback(), 0));
             var socket = new Socket(loopback(), mux.localAddress().getPort())) {
            socket.getOutputStream().write(new byte[]{(byte) 0xFF, (byte) 0xFF});
            socket.getOutputStream().flush();
            assertTrue(closedByServer(socket, Duration.ofSeconds(5)), "a 64 KiB first frame is refused before it is read");
        }
    }

    @Test
    @DisplayName("the ICE-TCP mux hands a valid first check to its agent after a flood from the same address")
    void validAfterFlood() throws Exception {
        try (var mux = IceTcpMux.open(STACK, new InetSocketAddress(loopback(), 0))) {
            var share = mux.share(loopback(), "frag");
            var flood = new ArrayList<Socket>();
            try {
                for (var index = 0; index < 3 * IceTcpMux.MAX_PENDING_PER_ADDRESS; index++) {
                    flood.add(new Socket(loopback(), mux.localAddress().getPort()));
                }
                try (var socket = new Socket(loopback(), mux.localAddress().getPort())) {
                    var check = request("frag:x");
                    var framed = ByteBuffer.allocate(2 + check.length).putShort((short) check.length).put(check).array();
                    socket.getOutputStream().write(framed);
                    socket.getOutputStream().flush();
                    var accepted = Thread.ofVirtual().start(() -> {
                        try (var connection = share.accept()) {
                            var frame = ByteBuffer.allocate(framed.length);
                            while (frame.hasRemaining() && connection.read(frame) >= 0) {
                                // reads the replayed first frame
                            }
                        } catch (IOException exception) {
                            throw new AssertionError(exception);
                        }
                    });
                    accepted.join(Duration.ofSeconds(5));
                    assertFalse(accepted.isAlive(), "the agent got the connection");
                }
            } finally {
                for (var socket : flood) {
                    socket.close();
                }
            }
        }
    }

    @Test
    @DisplayName("generated username fragments carry 96 random bits, so agents sharing a mux do not collide")
    void ufragEntropy() {
        var seen = new java.util.HashSet<String>();
        for (var index = 0; index < 20_000; index++) {
            var ufrag = IceParameters.generate().usernameFragment();
            assertTrue(ufrag.length() >= 16, ufrag);
            assertTrue(seen.add(ufrag), "a collision among 20,000 fragments");
        }
    }
}
