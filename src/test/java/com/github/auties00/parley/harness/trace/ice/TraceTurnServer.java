package com.github.auties00.parley.harness.trace.ice;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongSupplier;

/// A STUN and TURN server over UDP for the ICE traces, written from RFC 8489 and RFC 8656 on [StunWire], with no
/// Parley code: Binding, Allocate, Refresh, CreatePermission, ChannelBind, Send and Data indications and ChannelData,
/// behind the long-term credential mechanism, with every lifetime on the trace's virtual clock.
///
/// It keeps the RFC's lifetimes: an allocation lives the LIFETIME it granted (600 s by default, at most 3600 s,
/// RFC 8656 7.2), a permission 300 s (section 9), a channel binding 600 s (section 12); expired state is gone when
/// it is next looked at, and data for it is dropped. [#staleNonce()] makes the current nonce stale, so the next
/// authenticated request is answered 438 with a fresh one (RFC 8489 9.2.4), and [#restart()] forgets every
/// allocation, as a server that restarted does, so the clients' next requests on them get 437.
///
/// It is the peer of the clients, not a judge: the ICE wire monitor decides what the clients did right.
public final class TraceTurnServer implements AutoCloseable {
    /// The port the server listens on, RFC 8489 section 18.4.
    public static final int PORT = 3478;

    /// The user the server accepts.
    public static final String USERNAME = "trace";

    /// The password the server accepts.
    public static final String PASSWORD = "trace-password";

    /// The realm.
    public static final String REALM = "trace.test";

    /// The default allocation lifetime, RFC 8656 section 7.2: 10 minutes.
    static final long DEFAULT_LIFETIME_SECONDS = 600;

    /// The longest allocation lifetime, RFC 8656 section 7.2: 3600 s.
    static final long MAX_LIFETIME_SECONDS = 3600;

    /// The permission lifetime, RFC 8656 section 9: 300 s.
    static final long PERMISSION_SECONDS = 300;

    /// The channel binding lifetime, RFC 8656 section 12: 10 minutes.
    static final long CHANNEL_SECONDS = 600;

    /// The comprehension-required attributes the server understands; any other below `0x8000` is answered 420
    /// (RFC 8489 7.3.1).
    private static final Set<Integer> UNDERSTOOD = Set.of(StunWire.USERNAME, StunWire.MESSAGE_INTEGRITY,
            StunWire.MESSAGE_INTEGRITY_SHA256, StunWire.REALM, StunWire.NONCE, StunWire.LIFETIME,
            StunWire.REQUESTED_TRANSPORT, StunWire.DONT_FRAGMENT, StunWire.XOR_PEER_ADDRESS, StunWire.DATA_ATTRIBUTE,
            StunWire.CHANNEL_NUMBER, StunWire.REQUESTED_ADDRESS_FAMILY, StunWire.PASSWORD_ALGORITHM,
            StunWire.ERROR_CODE, StunWire.XOR_MAPPED_ADDRESS, StunWire.PRIORITY, StunWire.USE_CANDIDATE,
            StunWire.USERHASH);

    private final MemoryNetworkStack stack;
    private final InetAddress address;
    private final DatagramEndpoint listener;
    private final LongSupplier clock;
    private final byte[] key = StunWire.longTermKey(USERNAME, REALM, PASSWORD);
    private final Object lock = new Object();
    /// The allocations by the client's transport address as the server sees it; guarded by [#lock].
    private final Map<InetSocketAddress, Allocation> allocations = new HashMap<>();
    /// The nonce in use; guarded by [#lock].
    private String nonce;
    private int nonces;
    private int restarts;
    /// The source of the Data indications' transaction ids, seeded from the trace so the trace replays; guarded by
    /// [#lock].
    private final java.util.SplittableRandom random;
    private volatile boolean closed;

    /// Starts a server on `address`, port [#PORT].
    ///
    /// @param stack   the server's stack, on the public network
    /// @param address the server's address
    /// @param clock   the trace's virtual clock, in nanoseconds
    /// @param seed    the seed of the transaction ids the server makes up
    /// @throws IOException if the port cannot be bound
    public TraceTurnServer(MemoryNetworkStack stack, InetAddress address, LongSupplier clock, long seed)
            throws IOException {
        this.stack = stack;
        this.random = new java.util.SplittableRandom(seed);
        this.address = address;
        this.clock = clock;
        this.listener = stack.bindUdp(new InetSocketAddress(address, PORT));
        this.nonce = freshNonce();
        Thread.ofVirtual().name("trace-turn").start(this::serve);
    }

    /// {@return the server's address}
    public InetAddress address() {
        return address;
    }

    /// {@return the URI of the server as a STUN server}
    public String stunUri() {
        return "stun:" + address.getHostAddress() + ":" + PORT;
    }

    /// {@return the URI of the server as a TURN server over UDP}
    public String turnUri() {
        return "turn:" + address.getHostAddress() + ":" + PORT + "?transport=udp";
    }

    /// Makes the current nonce stale: the next authenticated request carrying it is answered 438 with a new one.
    public void staleNonce() {
        synchronized (lock) {
            nonce = freshNonce();
        }
    }

    /// Forgets every allocation, with its permissions and channels, as a restarted server does.
    public void restart() {
        List<Allocation> dropped;
        synchronized (lock) {
            dropped = new ArrayList<>(allocations.values());
            allocations.clear();
            nonce = freshNonce();
            restarts++;
        }
        dropped.forEach(allocation -> allocation.relay.close());
    }

    /// {@return the allocations that are alive now, by the client's transport address as the server sees it}
    public Map<InetSocketAddress, InetSocketAddress> liveAllocations() {
        synchronized (lock) {
            expire();
            var live = new HashMap<InetSocketAddress, InetSocketAddress>();
            allocations.forEach((client, allocation) -> live.put(client, allocation.relay.localAddress()));
            return live;
        }
    }

    /// {@return how many times the server restarted}
    public int restarts() {
        synchronized (lock) {
            return restarts;
        }
    }

    private String freshNonce() {
        // not the "obMatJos2" cookie of RFC 8489 9.2: this server offers no security features
        return "trace-nonce-" + (++nonces);
    }

    private long nowNanos() {
        return clock.getAsLong();
    }

    private void serve() {
        var buffer = ByteBuffer.allocate(0x10000);
        while (!closed) {
            InetSocketAddress client;
            try {
                buffer.clear();
                client = listener.receive(buffer);
            } catch (IOException exception) {
                return;
            }
            buffer.flip();
            var datagram = new byte[buffer.remaining()];
            buffer.get(datagram);
            try {
                handle(client, datagram);
            } catch (IOException | RuntimeException exception) {
                // a datagram the server cannot answer: a server drops it
            }
        }
    }

    private void handle(InetSocketAddress client, byte[] datagram) throws IOException {
        if (StunWire.isChannelRange(datagram)) {
            relayChannelData(client, datagram);
            return;
        }
        if (!StunWire.isStunRange(datagram)) {
            return;
        }
        StunWire.Message message;
        try {
            message = StunWire.decode(datagram);
        } catch (StunWire.Malformed malformed) {
            return;
        }
        if (message.messageClass() == StunWire.INDICATION) {
            if (message.method() == StunWire.SEND) {
                relaySend(client, message);
            }
            return;
        }
        if (message.messageClass() != StunWire.REQUEST) {
            return;
        }
        if (message.method() == StunWire.BINDING) {
            send(new StunWire.Writer(StunWire.SUCCESS, StunWire.BINDING, message.transactionId())
                    .xor(StunWire.XOR_MAPPED_ADDRESS, client).encode(null), client);
            return;
        }
        var unknown = new ArrayList<Integer>();
        for (var attribute : message.attributes()) {
            if (attribute.type() < 0x8000 && !UNDERSTOOD.contains(attribute.type())) {
                unknown.add(attribute.type());
            }
        }
        if (!unknown.isEmpty()) {
            var value = new byte[unknown.size() * 2];
            for (var i = 0; i < unknown.size(); i++) {
                value[2 * i] = (byte) (unknown.get(i) >> 8);
                value[2 * i + 1] = (byte) (int) unknown.get(i);
            }
            send(new StunWire.Writer(StunWire.ERROR, message.method(), message.transactionId())
                    .error(420, "Unknown Attribute").add(StunWire.UNKNOWN_ATTRIBUTES, value).encode(null), client);
            return;
        }
        byte[] response;
        synchronized (lock) {
            response = authenticate(message);
            if (response == null) {
                expire();
                response = switch (message.method()) {
                    case StunWire.ALLOCATE -> allocate(client, message);
                    case StunWire.REFRESH -> refresh(client, message);
                    case StunWire.CREATE_PERMISSION -> createPermission(client, message);
                    case StunWire.CHANNEL_BIND -> channelBind(client, message);
                    default -> error(message, 400, "Bad Request", key);
                };
            }
        }
        send(response, client);
    }

    /// {@return the 401 or 438 answer of a request that does not pass the long-term credential mechanism, or `null`
    /// when it does (RFC 8489 9.2.4)}
    private byte[] authenticate(StunWire.Message message) {
        var integrity = message.has(StunWire.MESSAGE_INTEGRITY) || message.has(StunWire.MESSAGE_INTEGRITY_SHA256);
        if (!integrity) {
            return challenge(message, 401, "Unauthenticated");
        }
        var username = message.text(StunWire.USERNAME);
        var realm = message.text(StunWire.REALM);
        var requestNonce = message.text(StunWire.NONCE);
        if (username.isEmpty() || realm.isEmpty() || requestNonce.isEmpty()) {
            return error(message, 400, "Bad Request", null);
        }
        if (!username.get().equals(USERNAME) || !realm.get().equals(REALM)
                || !StunWire.integrityValid(message, key).orElse(false)) {
            return challenge(message, 401, "Unauthenticated");
        }
        if (!requestNonce.get().equals(nonce)) {
            return challenge(message, 438, "Stale Nonce");
        }
        return null;
    }

    private byte[] challenge(StunWire.Message message, int code, String reason) {
        return new StunWire.Writer(StunWire.ERROR, message.method(), message.transactionId()).error(code, reason)
                .text(StunWire.REALM, REALM).text(StunWire.NONCE, nonce).encode(null);
    }

    private byte[] error(StunWire.Message message, int code, String reason, byte[] signingKey) {
        return new StunWire.Writer(StunWire.ERROR, message.method(), message.transactionId()).error(code, reason)
                .encode(signingKey);
    }

    private byte[] allocate(InetSocketAddress client, StunWire.Message message) throws IOException {
        var existing = allocations.get(client);
        if (existing != null) {
            if (MessageDigest.isEqual(existing.transactionId, message.transactionId())) {
                // a retransmission of the request that made the allocation gets the same answer (RFC 8656 7.2)
                return allocated(message, client, existing);
            }
            return error(message, 437, "Allocation Mismatch", key);
        }
        var transport = message.first(StunWire.REQUESTED_TRANSPORT);
        if (transport.isEmpty()) {
            return error(message, 400, "Bad Request", key);
        }
        if (transport.get().value().length != 4 || (transport.get().value()[0] & 0xFF) != 17) {
            return error(message, 442, "Unsupported Transport Protocol", key);
        }
        var relay = stack.bindUdp(new InetSocketAddress(address, 0));
        var allocation = new Allocation(client, relay, message.transactionId().clone(),
                nowNanos() + lifetime(message) * 1_000_000_000L, lifetime(message));
        allocations.put(client, allocation);
        Thread.ofVirtual().name("trace-turn-relay").start(() -> relayLoop(allocation));
        return allocated(message, client, allocation);
    }

    private byte[] allocated(StunWire.Message message, InetSocketAddress client, Allocation allocation) {
        return new StunWire.Writer(StunWire.SUCCESS, StunWire.ALLOCATE, message.transactionId())
                .xor(StunWire.XOR_RELAYED_ADDRESS, allocation.relay.localAddress())
                .xor(StunWire.XOR_MAPPED_ADDRESS, client).u32(StunWire.LIFETIME, allocation.lifetimeSeconds)
                .encode(key);
    }

    /// {@return the lifetime a request asks for, as RFC 8656 7.2 grants it: the default when absent or shorter,
    /// capped at the maximum}
    private static long lifetime(StunWire.Message message) {
        var requested = message.u32(StunWire.LIFETIME).orElse(DEFAULT_LIFETIME_SECONDS);
        return Math.min(MAX_LIFETIME_SECONDS, Math.max(DEFAULT_LIFETIME_SECONDS, requested));
    }

    private byte[] refresh(InetSocketAddress client, StunWire.Message message) {
        var allocation = allocations.get(client);
        if (allocation == null) {
            return error(message, 437, "Allocation Mismatch", key);
        }
        var requested = message.u32(StunWire.LIFETIME);
        if (requested.isPresent() && requested.get() == 0) {
            allocations.remove(client);
            allocation.relay.close();
            return new StunWire.Writer(StunWire.SUCCESS, StunWire.REFRESH, message.transactionId())
                    .u32(StunWire.LIFETIME, 0).encode(key);
        }
        allocation.lifetimeSeconds = lifetime(message);
        allocation.expiresNanos = nowNanos() + allocation.lifetimeSeconds * 1_000_000_000L;
        return new StunWire.Writer(StunWire.SUCCESS, StunWire.REFRESH, message.transactionId())
                .u32(StunWire.LIFETIME, allocation.lifetimeSeconds).encode(key);
    }

    private byte[] createPermission(InetSocketAddress client, StunWire.Message message) {
        var allocation = allocations.get(client);
        if (allocation == null) {
            return error(message, 437, "Allocation Mismatch", key);
        }
        var peers = new ArrayList<InetSocketAddress>();
        for (var attribute : message.all(StunWire.XOR_PEER_ADDRESS)) {
            var peer = StunWire.decodeXorAddress(attribute.value(), message.transactionId());
            if (peer.isEmpty()) {
                return error(message, 400, "Bad Request", key);
            }
            peers.add(peer.get());
        }
        if (peers.isEmpty()) {
            return error(message, 400, "Bad Request", key);
        }
        var expiry = nowNanos() + PERMISSION_SECONDS * 1_000_000_000L;
        peers.forEach(peer -> allocation.permissions.put(peer.getAddress(), expiry));
        return new StunWire.Writer(StunWire.SUCCESS, StunWire.CREATE_PERMISSION, message.transactionId())
                .encode(key);
    }

    private byte[] channelBind(InetSocketAddress client, StunWire.Message message) {
        var allocation = allocations.get(client);
        if (allocation == null) {
            return error(message, 437, "Allocation Mismatch", key);
        }
        var channel = message.channelNumber();
        var peer = message.xorAddress(StunWire.XOR_PEER_ADDRESS);
        if (channel.isEmpty() || peer.isEmpty() || channel.get() < 0x4000 || channel.get() > 0x4FFF) {
            return error(message, 400, "Bad Request", key);
        }
        var bound = allocation.peersByChannel.get(channel.get());
        var boundChannel = allocation.channelsByPeer.get(peer.get());
        if (bound != null && !bound.peer.equals(peer.get())
                || boundChannel != null && !boundChannel.equals(channel.get())) {
            return error(message, 400, "Bad Request", key);
        }
        var now = nowNanos();
        allocation.peersByChannel.put(channel.get(), new Channel(peer.get(), now + CHANNEL_SECONDS * 1_000_000_000L));
        allocation.channelsByPeer.put(peer.get(), channel.get());
        allocation.permissions.put(peer.get().getAddress(), now + PERMISSION_SECONDS * 1_000_000_000L);
        return new StunWire.Writer(StunWire.SUCCESS, StunWire.CHANNEL_BIND, message.transactionId()).encode(key);
    }

    /// Drops the allocations, permissions and channels whose time ran out; the caller holds [#lock].
    private void expire() {
        var now = nowNanos();
        var expired = new ArrayList<InetSocketAddress>();
        allocations.forEach((client, allocation) -> {
            if (allocation.expiresNanos <= now) {
                expired.add(client);
            }
            allocation.permissions.values().removeIf(expiry -> expiry <= now);
            allocation.peersByChannel.entrySet().removeIf(entry -> {
                if (entry.getValue().expiresNanos > now) {
                    return false;
                }
                allocation.channelsByPeer.remove(entry.getValue().peer);
                return true;
            });
        });
        expired.forEach(client -> allocations.remove(client).relay.close());
    }

    private void relaySend(InetSocketAddress client, StunWire.Message message) throws IOException {
        Optional<InetSocketAddress> peer = message.xorAddress(StunWire.XOR_PEER_ADDRESS);
        var data = message.first(StunWire.DATA_ATTRIBUTE);
        DatagramEndpoint relay;
        synchronized (lock) {
            expire();
            var allocation = allocations.get(client);
            if (allocation == null || peer.isEmpty() || data.isEmpty()
                    || !allocation.permissions.containsKey(peer.get().getAddress())) {
                return;
            }
            relay = allocation.relay;
        }
        relay.send(ByteBuffer.wrap(data.get().value()), peer.get());
    }

    private void relayChannelData(InetSocketAddress client, byte[] datagram) throws IOException {
        byte[] payload;
        try {
            payload = StunWire.channelPayload(datagram);
        } catch (StunWire.Malformed malformed) {
            return;
        }
        InetSocketAddress peer;
        DatagramEndpoint relay;
        synchronized (lock) {
            expire();
            var allocation = allocations.get(client);
            if (allocation == null) {
                return;
            }
            // a bound channel is all an outgoing ChannelData needs, RFC 8656 12.6; the permission guards what
            // comes back
            var channel = allocation.peersByChannel.get(StunWire.channel(datagram));
            if (channel == null) {
                return;
            }
            peer = channel.peer;
            relay = allocation.relay;
        }
        relay.send(ByteBuffer.wrap(payload), peer);
    }

    /// Relays what peers send to an allocation back to its client: over the channel bound to the peer, else in a
    /// Data indication (RFC 8656 11.3 and 12.7), when a permission lets the peer's address in (section 9).
    private void relayLoop(Allocation allocation) {
        var buffer = ByteBuffer.allocate(0x10000);
        while (!closed) {
            InetSocketAddress peer;
            try {
                buffer.clear();
                peer = allocation.relay.receive(buffer);
            } catch (IOException exception) {
                return;
            }
            buffer.flip();
            var payload = new byte[buffer.remaining()];
            buffer.get(payload);
            byte[] out;
            synchronized (lock) {
                expire();
                if (allocations.get(allocation.client) != allocation
                        || !allocation.permissions.containsKey(peer.getAddress())) {
                    continue;
                }
                var channel = allocation.channelsByPeer.get(peer);
                if (channel != null) {
                    out = StunWire.channelData(channel, payload);
                } else {
                    var transactionId = new byte[12];
                    random.nextBytes(transactionId);
                    out = new StunWire.Writer(StunWire.INDICATION, StunWire.DATA, transactionId)
                            .xor(StunWire.XOR_PEER_ADDRESS, peer).add(StunWire.DATA_ATTRIBUTE, payload).encode(null);
                }
            }
            try {
                send(out, allocation.client);
            } catch (IOException exception) {
                return;
            }
        }
    }

    private void send(byte[] datagram, InetSocketAddress to) throws IOException {
        if (!closed) {
            listener.send(ByteBuffer.wrap(datagram), to);
        }
    }

    @Override
    public void close() {
        closed = true;
        List<Allocation> all;
        synchronized (lock) {
            all = new ArrayList<>(allocations.values());
            allocations.clear();
        }
        all.forEach(allocation -> allocation.relay.close());
        listener.close();
    }

    /// One channel binding.
    private record Channel(InetSocketAddress peer, long expiresNanos) {
    }

    /// One allocation; guarded by the server's lock.
    private static final class Allocation {
        private final InetSocketAddress client;
        private final DatagramEndpoint relay;
        private final byte[] transactionId;
        private long expiresNanos;
        private long lifetimeSeconds;
        private final Map<InetAddress, Long> permissions = new HashMap<>();
        private final Map<Integer, Channel> peersByChannel = new HashMap<>();
        private final Map<InetSocketAddress, Integer> channelsByPeer = new HashMap<>();

        Allocation(InetSocketAddress client, DatagramEndpoint relay, byte[] transactionId, long expiresNanos,
                   long lifetimeSeconds) {
            this.client = client;
            this.relay = relay;
            this.transactionId = transactionId;
            this.expiresNanos = expiresNanos;
            this.lifetimeSeconds = lifetimeSeconds;
        }
    }
}
