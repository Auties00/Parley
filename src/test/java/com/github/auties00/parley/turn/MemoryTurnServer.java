package com.github.auties00.parley.turn;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/// A STUN and TURN server over UDP on a [MemoryNetworkStack], for NAT traversal tests: it answers Binding with the
/// source it sees and relays through allocations with permissions and channels, without authentication (a TURN
/// client accepts an unchallenged Allocate success).
public final class MemoryTurnServer implements AutoCloseable {
    /// The port the server listens on.
    public static final int PORT = 3478;

    /// The stack the server and its relays bind on.
    private final MemoryNetworkStack stack;

    /// The listening socket.
    private final DatagramEndpoint listener;

    /// The allocations by client address.
    private final Map<InetSocketAddress, Allocation> allocations = new ConcurrentHashMap<>();

    /// Every socket to close with the server.
    private final List<DatagramEndpoint> sockets = new CopyOnWriteArrayList<>();

    /// Starts a server on `address`, port [#PORT], of a stack whose host is on the public network.
    ///
    /// @param stack   the server's stack
    /// @param address the server's address
    public MemoryTurnServer(MemoryNetworkStack stack, InetAddress address) throws IOException {
        this.stack = stack;
        this.listener = stack.bindUdp(new InetSocketAddress(address, PORT));
        sockets.add(listener);
        Thread.ofVirtual().name("memory-turn").start(this::serve);
    }

    /// {@return the URI of the server as a STUN server}
    public String stunUri() {
        return "stun:" + listener.localAddress().getAddress().getHostAddress() + ":" + PORT;
    }

    /// {@return the URI of the server as a TURN server over UDP}
    public String turnUri() {
        return "turn:" + listener.localAddress().getAddress().getHostAddress() + ":" + PORT + "?transport=udp";
    }

    /// {@return the allocations granted so far and still open}
    public int allocations() {
        return allocations.size();
    }

    /// Answers requests until the server closes.
    private void serve() {
        var buffer = ByteBuffer.allocate(0x10000);
        while (true) {
            InetSocketAddress client;
            try {
                buffer.clear();
                client = listener.receive(buffer);
            } catch (IOException exception) {
                return;
            }
            buffer.flip();
            try {
                handle(client, buffer);
            } catch (IOException | RuntimeException exception) {
                // a malformed or unanswerable message
            }
        }
    }

    /// Handles one message from a client.
    private void handle(InetSocketAddress client, ByteBuffer packet) throws IOException {
        if (ChannelData.isChannelData(packet)) {
            var allocation = allocations.get(client);
            if (allocation != null) {
                var peer = allocation.peersByChannel.get(ChannelData.channel(packet));
                if (peer != null) {
                    allocation.relay.send(ChannelData.payload(packet), peer);
                }
            }
            return;
        }
        if (!StunMessage.isStun(packet)) {
            return;
        }
        StunMessage message;
        try {
            message = StunMessage.decode(packet);
        } catch (StunFormatException exception) {
            return;
        }
        if (message.messageClass() == StunClass.INDICATION && StunMethod.SEND.equals(message.method())) {
            var allocation = allocations.get(client);
            var peer = message.attribute(StunAttribute.XorPeerAddress.class);
            var data = message.attribute(StunAttribute.Data.class);
            if (allocation != null && peer.isPresent() && data.isPresent()
                    && allocation.permissions.contains(peer.get().address().getAddress())) {
                allocation.relay.send(data.get().value(), peer.get().address());
            }
            return;
        }
        if (message.messageClass() != StunClass.REQUEST) {
            return;
        }
        var response = switch (message.method().code()) {
            case 0x001 /* Binding */ -> message.successResponse(List.of(new StunAttribute.XorMappedAddress(client)));
            case 0x003 /* Allocate */ -> allocate(client, message);
            case 0x004 /* Refresh */ -> {
                var lifetime = message.attribute(StunAttribute.Lifetime.class).map(StunAttribute.Lifetime::lifetime);
                if (lifetime.isPresent() && lifetime.get().isZero()) {
                    var removed = allocations.remove(client);
                    if (removed != null) {
                        removed.relay.close();
                    }
                }
                yield message.successResponse(List.of(new StunAttribute.Lifetime(lifetime.orElse(Duration.ofMinutes(10)))));
            }
            case 0x008 /* CreatePermission */ -> {
                var allocation = allocations.get(client);
                if (allocation == null) {
                    yield message.errorResponse(437, "Allocation Mismatch", List.of());
                }
                message.attributes(StunAttribute.XorPeerAddress.class)
                        .forEach(peer -> allocation.permissions.add(peer.address().getAddress()));
                yield message.successResponse(List.of());
            }
            case 0x009 /* ChannelBind */ -> {
                var allocation = allocations.get(client);
                var channel = message.attribute(StunAttribute.ChannelNumber.class);
                var peer = message.attribute(StunAttribute.XorPeerAddress.class);
                if (allocation == null || channel.isEmpty() || peer.isEmpty()) {
                    yield message.errorResponse(400, "Bad Request", List.of());
                }
                allocation.peersByChannel.put(channel.get().channel(), peer.get().address());
                allocation.channelsByPeer.put(peer.get().address(), channel.get().channel());
                allocation.permissions.add(peer.get().address().getAddress());
                yield message.successResponse(List.of());
            }
            default -> message.errorResponse(400, "Bad Request", List.of());
        };
        listener.send(response.encode(true), client);
    }

    /// Grants an allocation with a relay socket of its own.
    private StunMessage allocate(InetSocketAddress client, StunMessage request) throws IOException {
        var existing = allocations.get(client);
        if (existing != null) {
            return request.successResponse(List.of(new StunAttribute.XorRelayedAddress(existing.relay.localAddress()),
                    new StunAttribute.XorMappedAddress(client), new StunAttribute.Lifetime(Duration.ofMinutes(10))));
        }
        var relay = stack.bindUdp(new InetSocketAddress(listener.localAddress().getAddress(), 0));
        sockets.add(relay);
        var allocation = new Allocation(client, relay);
        allocations.put(client, allocation);
        Thread.ofVirtual().name("memory-turn-relay").start(() -> relayLoop(allocation));
        return request.successResponse(List.of(new StunAttribute.XorRelayedAddress(relay.localAddress()),
                new StunAttribute.XorMappedAddress(client), new StunAttribute.Lifetime(Duration.ofMinutes(10))));
    }

    /// Relays what peers send to an allocation's relay socket back to its client, over a channel when one is bound.
    private void relayLoop(Allocation allocation) {
        var buffer = ByteBuffer.allocate(0x10000);
        while (true) {
            InetSocketAddress peer;
            try {
                buffer.clear();
                peer = allocation.relay.receive(buffer);
            } catch (IOException exception) {
                return;
            }
            buffer.flip();
            if (!allocation.permissions.contains(peer.getAddress())) {
                continue;
            }
            try {
                var channel = allocation.channelsByPeer.get(peer);
                if (channel != null) {
                    listener.send(ChannelData.encode(channel, buffer, false), allocation.client);
                } else {
                    var indication = StunMessage.indication(StunMethod.DATA, List.of(
                            new StunAttribute.XorPeerAddress(peer), new StunAttribute.Data(buffer)));
                    listener.send(indication.encode(false), allocation.client);
                }
            } catch (IOException exception) {
                return;
            }
        }
    }

    @Override
    public void close() {
        sockets.forEach(DatagramEndpoint::close);
    }

    /// One allocation.
    private static final class Allocation {
        private final InetSocketAddress client;
        private final DatagramEndpoint relay;
        private final Set<InetAddress> permissions = ConcurrentHashMap.newKeySet();
        private final Map<Integer, InetSocketAddress> peersByChannel = new ConcurrentHashMap<>();
        private final Map<InetSocketAddress, Integer> channelsByPeer = new ConcurrentHashMap<>();

        Allocation(InetSocketAddress client, DatagramEndpoint relay) {
            this.client = client;
            this.relay = relay;
        }
    }
}
