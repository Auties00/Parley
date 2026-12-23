package com.github.auties00.parley.turn;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;

import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.stun.StunAddressFamily;
import com.github.auties00.parley.stun.StunAttribute.ErrorCode;
import com.github.auties00.parley.stun.StunAttribute.XorPeerAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.zip.CRC32;

/// A relayed transport address held on a TURN server (or one per family, for a dual-stack allocation), with the
/// permissions and channels that let peers reach it.
///
/// [TurnClient#allocate(TurnAllocationOptions,Duration)] creates the allocation; from then on its refresh timer keeps
/// it alive: the allocation is refreshed a minute before its lifetime ends, every permission every four minutes
/// (permissions last five) and every channel binding every nine minutes (bindings last ten), until [#close()] deletes
/// it. A peer can send to the relayed address only once [#createPermission(InetAddress,Duration)] (or
/// [#bindChannel(InetSocketAddress,Duration)]) installed a permission for its IP address.
///
/// [#send(ByteBuffer,InetSocketAddress)] relays a datagram to a peer as ChannelData when a channel is bound to it and
/// as a Send indication otherwise, the indication carrying `DONT-FRAGMENT` when the Allocate request did and the
/// server accepted it; datagrams from peers reach the [TurnDataReceiver] of the [TurnAllocationOptions].
///
/// An allocation fails when the server reports it gone (437 Allocation Mismatch), when a refresh cannot reach the
/// server before the allocation expires, or when the connection to the server ends; [#isActive()] then turns `false`
/// and sends fail.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
public final class TurnAllocation implements AutoCloseable {
    /// The logger of the allocation.
    private static final System.Logger LOGGER = ContextLogger.of(TurnAllocation.class);

    /// How long a refresh may take before it counts as failed.
    private static final Duration REFRESH_TIMEOUT = Duration.ofSeconds(10);

    /// The longest datagram [#send(ByteBuffer,InetSocketAddress)] relays: what fits in a Send indication next to an
    /// IPv6 `XOR-PEER-ADDRESS` and `DONT-FRAGMENT` within the 65535 bytes a STUN message's length counts.
    static final int MAX_DATA = 0xFFFF - 24 - 4 - 4 - 3;

    /// The longest CreatePermission request: the largest UDP payload of an IPv4 datagram, so a request fits on every
    /// transport.
    private static final int MAX_PERMISSION_REQUEST = 65_507;

    /// The credential bytes a CreatePermission request leaves room for, beyond those of the current credentials: a
    /// 512-byte `USERNAME`, a 763-byte `REALM` and `NONCE` (the longest RFC 8489 allows), a `PASSWORD-ALGORITHMS`
    /// list of sixteen algorithms, `PASSWORD-ALGORITHM`, `MESSAGE-INTEGRITY-SHA256` and `FINGERPRINT`, so a challenge
    /// that brings new credentials while the request is retried does not push it past [#MAX_PERMISSION_REQUEST].
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
    private static final int PERMISSION_CREDENTIAL_RESERVE = StunMessage.HEADER_LENGTH + (4 + 512) + 2 * (4 + 764)
            + (4 + 16 * 4) + (4 + 4) + 36 + 8;

    /// The shortest time from a granted lifetime to the refresh it schedules: half of the one-second lifetime, the
    /// shortest nonzero one `LIFETIME` can carry, so even a server that grants that little is refreshed in time and
    /// never at the round-trip rate.
    private static final long MIN_REFRESH_NANOS = Duration.ofMillis(500).toNanos();

    /// How soon a failed refresh of a still-valid allocation is retried.
    private static final long RETRY_NANOS = Duration.ofSeconds(5).toNanos();

    /// The client the allocation belongs to.
    private final TurnClient client;

    /// The relayed transport addresses, the requested family first: one, or two for a dual-stack allocation.
    private final List<InetSocketAddress> relayedAddresses;

    /// Why the second family of a dual-stack allocation was not granted, when the server said so.
    private final Optional<StunAttribute.AddressErrorCode> addressError;

    /// The ICMP errors the server reported in Data indications.
    private final java.util.concurrent.atomic.AtomicLong icmpErrors = new java.util.concurrent.atomic.AtomicLong();

    /// The last ICMP error the server reported, or `null` before one.
    private volatile TurnIcmpError lastIcmpError;

    /// The server-reflexive address of the client as the server saw it.
    private final Optional<InetSocketAddress> mappedAddress;

    /// The options the allocation was created with.
    private final TurnAllocationOptions options;

    /// The refresh intervals.
    private final TurnTimers timers;

    /// The clock of deadlines.
    private final MonotonicClock clock;

    /// The lock that guards the refresh state.
    private final ReentrantLock lock = new ReentrantLock();

    /// Signalled when the refresh state changes, to wake the refresh timer.
    private final Condition changed = lock.newCondition();

    /// The current lifetime; guarded by [#lock].
    private Duration lifetime;

    /// When the allocation expires; written under [#lock], read without it by [#isActive()].
    private volatile long expiresAt;

    /// When the allocation is next refreshed; guarded by [#lock].
    private long refreshAt;

    /// When each permission is next refreshed, by peer IP; written under [#lock].
    private final Map<InetAddress, Long> permissions = new ConcurrentHashMap<>();

    /// The peer IPs whose permission a CreatePermission or ChannelBind of this client is installing, by the number of
    /// such requests in flight; written under [#lock]. A Data indication from such a peer is delivered, since the
    /// server relays from it once it granted the permission, which may be before the client read the response.
    private final Map<InetAddress, Integer> installingPermissions = new ConcurrentHashMap<>();

    /// The Data indications dropped because no permission was installed for their peer.
    private final java.util.concurrent.atomic.AtomicLong unpermittedIndications = new java.util.concurrent.atomic.AtomicLong();

    /// When each channel binding is next refreshed, by channel; guarded by [#lock].
    private final Map<Integer, Long> channelRefreshes = new HashMap<>();

    /// The channel bound to each peer.
    private final Map<InetSocketAddress, Integer> channelsByPeer = new ConcurrentHashMap<>();

    /// The peer bound to each channel.
    private final Map<Integer, InetSocketAddress> peersByChannel = new ConcurrentHashMap<>();

    /// The next channel number never given to a peer; guarded by [#lock].
    private int nextChannel = ChannelData.MIN_CHANNEL;

    /// The channel number of each peer whose ChannelBind is in flight; guarded by [#lock]. A second caller for the
    /// peer waits for that request instead of binding a second number, which the server would refuse with 400, since
    /// a peer is bound to one channel at most (RFC 8656 section 12).
    private final Map<InetSocketAddress, Integer> pendingChannels = new HashMap<>();

    /// The peer of each channel whose ChannelBind is in flight, by channel; written under [#lock]. A ChannelData
    /// message on such a channel is delivered, since the server relays the peer's datagrams on it once it bound the
    /// channel, which may be before the client read the response (RFC 8656 section 12).
    private final Map<Integer, InetSocketAddress> installingChannels = new ConcurrentHashMap<>();

    /// The channel number of each peer whose binding failed or was dropped, kept for the next binding of the same
    /// peer; guarded by [#lock]. A ChannelBind whose answer was lost may still have bound the number at the server, so
    /// it is never given to another peer, and binding the same peer to it again is a refresh.
    private final Map<InetSocketAddress, Integer> unboundChannels = new HashMap<>();

    /// The receiver of relayed data, or `null` to drop it.
    private final TurnDataReceiver receiver;

    /// The token of the port reserved by `EVEN-PORT`, if the server reported one.
    private final Optional<TurnReservationToken> reservationToken;

    /// Whether the allocation is usable.
    private volatile boolean active = true;

    /// The IPv4 peer of the last Data indication read in place, or `null`.
    private volatile DecodedPeer lastPeer;

    /// A decoded IPv4 peer address with the bytes it was decoded from.
    ///
    /// @param key     the port and address, `port << 32 | address`
    /// @param address the address
    private record DecodedPeer(long key, InetSocketAddress address) {
    }

    /// Creates the allocation the server granted.
    TurnAllocation(TurnClient client, List<InetSocketAddress> relayedAddresses,
                   Optional<StunAttribute.AddressErrorCode> addressError, Optional<InetSocketAddress> mappedAddress,
                   Duration lifetime, TurnAllocationOptions options, TurnTimers timers, MonotonicClock clock,
                   Optional<TurnReservationToken> reservationToken) {
        this.client = client;
        this.receiver = options.receiver().orElse(null);
        this.reservationToken = reservationToken;
        this.relayedAddresses = List.copyOf(relayedAddresses);
        this.addressError = addressError;
        this.mappedAddress = mappedAddress;
        this.options = options;
        this.timers = timers;
        this.clock = clock;
        setLifetime(lifetime);
    }

    /// {@return the relayed transport address peers send to, of the family the options asked for first}
    public InetSocketAddress relayedAddress() {
        return relayedAddresses.getFirst();
    }

    /// {@return every relayed transport address of the allocation, the requested family first: one, or an IPv4 and
    /// an IPv6 one for a dual-stack allocation the server fully granted}
    ///
    /// Peers send to the address of their own family; the server relays what this client sends to a peer from the
    /// address of the peer's family.
    public List<InetSocketAddress> relayedAddresses() {
        return relayedAddresses;
    }

    /// {@return the relayed transport address of a family, or an empty optional when the allocation has none}
    ///
    /// @param family the family
    public Optional<InetSocketAddress> relayedAddress(StunAddressFamily family) {
        Objects.requireNonNull(family, "family cannot be null");
        return relayedAddresses.stream()
                .filter(address -> StunAddressFamily.of(address.getAddress()) == family)
                .findFirst();
    }

    /// {@return why the server granted only one family of a dual-stack allocation, from the Allocate response's
    /// `ADDRESS-ERROR-CODE`, or an empty optional when it granted both, the allocation was not dual-stack, or the
    /// server gave no reason}
    ///
    /// A 440 Address Family not Supported means the server never relays that family; a 508 Insufficient Capacity
    /// that it may later, and RFC 8656 section 7.3 asks clients to wait at least a minute before asking again.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
    public Optional<StunAttribute.AddressErrorCode> addressError() {
        return addressError;
    }

    /// {@return how many ICMP errors the server reported in Data indications: the relay's datagrams to a peer that
    /// the network refused, such as an unreachable port}
    ///
    /// Such an indication carries no data, so nothing reaches the [TurnDataReceiver].
    public long icmpErrorsReceived() {
        return icmpErrors.get();
    }

    /// {@return how many Data indications were dropped because their `XOR-PEER-ADDRESS` names a peer the client
    /// installed no permission for}
    ///
    /// RFC 8656 section 12.6 has the client discard them: a server relays only from permitted peers, and a Data
    /// indication carries no integrity, so one from another peer is forged or misrouted.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
    public long unpermittedIndicationsDropped() {
        return unpermittedIndications.get();
    }

    /// {@return the last ICMP error the server reported, or an empty optional before one}
    public Optional<TurnIcmpError> lastIcmpError() {
        return Optional.ofNullable(lastIcmpError);
    }

    /// {@return the client's server-reflexive address as the TURN server saw it, from the Allocate response's
    /// `XOR-MAPPED-ADDRESS`, or an empty optional when the server did not report it}
    public Optional<InetSocketAddress> mappedAddress() {
        return mappedAddress;
    }

    /// {@return the `RESERVATION-TOKEN` of the port the server reserved for an `EVEN-PORT` request that asked for the
    /// next port, to pass to [TurnAllocationOptions#withReservationToken(TurnReservationToken)]; empty otherwise}
    public Optional<TurnReservationToken> reservationToken() {
        return reservationToken;
    }

    /// {@return whether the server accepted `DONT-FRAGMENT`, so Send indications carry it too}
    public boolean dontFragment() {
        return options.dontFragment();
    }

    /// {@return the TURN server holding the allocation}
    public TurnServer server() {
        return client.server();
    }

    /// {@return the lifetime the server granted at the last refresh}
    public Duration lifetime() {
        lock.lock();
        try {
            return lifetime;
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the allocation is usable: not closed, not expired, and not reported gone by the server}
    public boolean isActive() {
        return active && expiresAt - clock.nanos() > 0 && !client.isClosed();
    }

    /// {@return the largest datagram a peer receives through the relay without IP fragmentation, after the IP, UDP
    /// or TCP and ChannelData overhead of both legs}
    public int maxPayloadSize() {
        var smallest = Integer.MAX_VALUE;
        for (var relayed : relayedAddresses) {
            smallest = Math.min(smallest, client.maxPayloadSize(relayed));
        }
        return smallest;
    }

    /// {@return whether a permission for `peer` is installed}
    ///
    /// @param peer the peer's IP address
    public boolean hasPermission(InetAddress peer) {
        lock.lock();
        try {
            return permissions.containsKey(peer);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the channel bound to `peer`, or an empty optional when none is}
    ///
    /// @param peer the peer's address
    public OptionalInt channel(InetSocketAddress peer) {
        var channel = channelsByPeer.get(peer);
        return channel == null ? OptionalInt.empty() : OptionalInt.of(channel);
    }

    /// Installs a permission for one peer IP address; see [#createPermissions(Collection,Duration)].
    ///
    /// @param peer    the peer's IP address
    /// @param timeout the longest time the request may take
    /// @throws TurnException        if the server refused the permission (403 Forbidden, 443 family mismatch)
    /// @throws IOException          if the server did not answer or the allocation is no longer active
    /// @throws InterruptedException if the calling thread is interrupted
    public void createPermission(InetAddress peer, Duration timeout) throws IOException, InterruptedException {
        createPermissions(List.of(peer), timeout);
    }

    /// Installs permissions for peer IP addresses, blocking until the server answers.
    ///
    /// The peers go in one CreatePermission request, or, when they do not fit in one datagram (more than about 5300
    /// IPv4 or 2600 IPv6 peers), in several sent one after the other; when one is refused or unanswered, the
    /// permissions of the requests before it are installed and those of the requests after it are not asked for.
    /// Installed permissions are refreshed every four minutes for as long as the allocation lives. Installing a
    /// permission that already exists refreshes it.
    ///
    /// @param peers   the peers' IP addresses, at least one
    /// @param timeout the longest time the requests may take together
    /// @throws TurnException            if the server refused the permissions
    /// @throws IOException              if the server did not answer or the allocation is no longer active
    /// @throws InterruptedException     if the calling thread is interrupted
    /// @throws IllegalArgumentException if `peers` is empty
    public void createPermissions(Collection<InetAddress> peers, Duration timeout) throws IOException, InterruptedException {
        Objects.requireNonNull(peers, "peers cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        if (peers.isEmpty()) {
            throw new IllegalArgumentException("no peer");
        }
        ensureActive();
        var all = new ArrayList<InetAddress>(peers.size());
        for (var peer : peers) {
            all.add(Objects.requireNonNull(peer, "peer cannot be null"));
        }
        var deadline = Timeouts.deadline(clock.nanos(), timeout);
        var budget = MAX_PERMISSION_REQUEST - Math.max(client.requestOverhead(), PERMISSION_CREDENTIAL_RESERVE);
        var from = 0;
        var length = 0;
        for (var index = 0; index < all.size(); index++) {
            // an XOR-PEER-ADDRESS takes a 4-byte header and 8 bytes for an IPv4 address, 20 for an IPv6 one
            var attribute = all.get(index) instanceof Inet6Address ? 24 : 12;
            if (length + attribute > budget && index > from) {
                createPermissionBatch(all.subList(from, index), deadline);
                from = index;
                length = 0;
            }
            length += attribute;
        }
        createPermissionBatch(all.subList(from, all.size()), deadline);
    }

    /// Installs the permissions of `peers` with one CreatePermission request, which must fit in a STUN message,
    /// waiting for the answer until `deadline`, a reading of the allocation's clock.
    private void createPermissionBatch(List<InetAddress> peers, long deadline) throws IOException, InterruptedException {
        var attributes = new ArrayList<StunAttribute>(peers.size());
        for (var peer : peers) {
            attributes.add(new XorPeerAddress(new InetSocketAddress(peer, 0)));
        }
        var timeout = Duration.ofNanos(Math.max(1, deadline - clock.nanos()));
        installing(peers);
        try {
            var response = client.transact(StunMethod.CREATE_PERMISSION, attributes, timeout);
            requireSuccess(response, "CreatePermission");
            lock.lock();
            try {
                var due = clock.nanos() + timers.permissionRefresh().toNanos();
                peers.forEach(peer -> permissions.put(peer, due));
                changed.signalAll();
            } finally {
                lock.unlock();
            }
        } finally {
            installed(peers);
        }
    }

    /// Records that a request installing the permissions of `peers` is in flight.
    private void installing(Collection<InetAddress> peers) {
        lock.lock();
        try {
            peers.forEach(peer -> installingPermissions.merge(peer, 1, Integer::sum));
        } finally {
            lock.unlock();
        }
    }

    /// Records that a request [#installing(Collection)] recorded ended, granted or not.
    private void installed(Collection<InetAddress> peers) {
        lock.lock();
        try {
            peers.forEach(peer -> installingPermissions.computeIfPresent(peer, (_, count) -> count > 1 ? count - 1 : null));
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether the client holds or is installing a permission for the IP of `peer`, so the server relays
    /// its datagrams}
    ///
    /// The in-flight record is read first: a request publishes the installed permission before it ends that record,
    /// so a permission installed between the two reads is still found, where the other order could miss both.
    private boolean permitted(InetSocketAddress peer) {
        var address = peer.getAddress();
        return installingPermissions.containsKey(address) || permissions.containsKey(address);
    }

    /// Binds a channel to a peer, blocking until the server answers, and returns the channel number.
    ///
    /// The binding also installs a permission for the peer's IP address. From now on [#send(ByteBuffer,InetSocketAddress)]
    /// sends to the peer as ChannelData, four bytes of overhead instead of a Send indication's thirty-six or more.
    /// The binding is refreshed every nine minutes. Binding an already bound peer returns its channel at once, and
    /// binding a peer whose binding another call has in flight waits for that call's answer (within `timeout`), so a
    /// peer is never bound to two channels. A peer whose binding failed is bound to the same number on the next call.
    ///
    /// @param peer    the peer's address
    /// @param timeout the longest time the request may take
    /// @return the channel number, `0x4000..0x4FFF`
    /// @throws TurnException        if the server refused the binding, or every channel number is used
    /// @throws IOException          if the server did not answer or the allocation is no longer active
    /// @throws InterruptedException if the calling thread is interrupted
    /// @throws IllegalArgumentException if `peer` is unresolved
    public int bindChannel(InetSocketAddress peer, Duration timeout) throws IOException, InterruptedException {
        Objects.requireNonNull(peer, "peer cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        if (peer.getAddress() == null) {
            throw new IllegalArgumentException("the peer address is unresolved");
        }
        ensureActive();
        var existing = channelsByPeer.get(peer);
        if (existing != null) {
            return existing;
        }
        var deadline = Timeouts.deadline(clock.nanos(), timeout);
        int channel;
        lock.lock();
        try {
            while (pendingChannels.containsKey(peer)) {
                var left = deadline - clock.nanos();
                if (left <= 0) {
                    throw new IOException("the ChannelBind another call sent for the peer did not finish in time");
                }
                changed.awaitNanos(left);
            }
            existing = channelsByPeer.get(peer);
            if (existing != null) {
                return existing;
            }
            var reserved = unboundChannels.remove(peer);
            if (reserved != null) {
                channel = reserved;
            } else if (nextChannel > ChannelData.MAX_CHANNEL) {
                throw new TurnException("every channel number is bound");
            } else {
                channel = nextChannel++;
            }
            pendingChannels.put(peer, channel);
            installingChannels.put(channel, peer);
        } finally {
            lock.unlock();
        }
        var bound = false;
        var address = List.of(peer.getAddress());
        installing(address);
        try {
            sendChannelBind(channel, peer, Duration.ofNanos(Math.max(0, deadline - clock.nanos())));
            bound = true;
        } finally {
            lock.lock();
            try {
                pendingChannels.remove(peer);
                if (bound) {
                    var now = clock.nanos();
                    channelRefreshes.put(channel, now + timers.channelRefresh().toNanos());
                    permissions.put(peer.getAddress(), now + timers.permissionRefresh().toNanos());
                    peersByChannel.put(channel, peer);
                    channelsByPeer.put(peer, channel);
                } else {
                    unboundChannels.put(peer, channel);
                }
                installingChannels.remove(channel);
                changed.signalAll();
            } finally {
                lock.unlock();
            }
            installed(address);
        }
        return channel;
    }

    /// Relays one datagram to a peer.
    ///
    /// The datagram is the buffer's remaining bytes. It goes out as ChannelData when a channel is bound to the peer,
    /// and as a Send indication otherwise. The server drops it unless a permission for the peer's IP address is
    /// installed.
    ///
    /// @param data the datagram, at most 65500 bytes
    /// @param peer the peer's address
    /// @throws IOException if the datagram is longer, the allocation is no longer active or the connection to the
    ///                     server failed
    public void send(ByteBuffer data, InetSocketAddress peer) throws IOException {
        send(data, peer, null);
    }

    /// Relays one datagram to a peer, as [#send(ByteBuffer,InetSocketAddress)] does, reporting to `accounting` whether
    /// its frame was written or discarded when the connection to the server is a stream.
    ///
    /// Over TCP or TLS a datagram is queued on the connection's [FrameWriter], which drops the oldest frames when the
    /// stream stalls; the accounting is how a sender that counts its traffic learns which of its datagrams left. It is
    /// told on the writer's thread, or on the thread of a sender whose frame pushed it out of a full queue, under the
    /// writer's lock, so it only updates counters: it must not block, and must not send on this allocation or call
    /// the writer.
    ///
    /// @param data       the datagram, at most 65500 bytes
    /// @param peer       the peer's address
    /// @param accounting told once the frame was written or discarded, with the datagram's length, or `null` for
    ///                   none; not told when this method throws, or over UDP
    /// @throws IOException if the datagram is longer, the allocation is no longer active or the connection to the
    ///                     server failed
    public void send(ByteBuffer data, InetSocketAddress peer, FrameWriter.Accounting accounting) throws IOException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(peer, "peer cannot be null");
        if (data.remaining() > MAX_DATA) {
            throw new IOException("a datagram of " + data.remaining() + " bytes does not fit a TURN message");
        }
        ensureActive();
        var channel = channelsByPeer.get(peer);
        if (channel != null) {
            client.sendChannelData(channel, data, accounting);
            return;
        }
        if (peer.getAddress() == null) {
            throw new IllegalArgumentException("the peer address is unresolved");
        }
        client.sendIndication(peer, options.dontFragment(), data, accounting);
    }

    /// Deletes the allocation and closes the client it belongs to; see [TurnClient#close()].
    @Override
    public void close() {
        client.close();
    }

    /// Delivers a ChannelData message from the server.
    void onChannelData(ByteBuffer packet, long arrival) {
        var channel = ChannelData.channel(packet);
        var peer = peersByChannel.get(channel);
        if (peer == null) {
            // a binding is published before it leaves installingChannels, so a miss in both maps read in this
            // order is the binding that finished between the two reads: the first map holds it by now
            peer = installingChannels.get(channel);
            if (peer == null) {
                peer = peersByChannel.get(channel);
            }
        }
        var current = receiver;
        if (peer != null && current != null) {
            deliver(current, peer, ChannelData.payload(packet), arrival);
        }
    }

    /// Delivers a Data indication from the server read in place, without decoding it into a [StunMessage].
    ///
    /// The fast path of a relayed call whose channel binding has not succeeded: the datagram reaches the receiver as
    /// a writable slice of the client's own receive buffer, as ChannelData does, so the layers above unprotect it in
    /// place instead of copying it out of a read-only attribute view. Only an indication made of `XOR-PEER-ADDRESS`,
    /// `DATA` and a trailing `FINGERPRINT` qualifies; any other attribute, an `ICMP` report among them, leaves the
    /// message to [#onDataIndication(StunMessage,long)].
    ///
    /// @param packet  a STUN Data indication, from its position to its limit, which [StunMessage#isStun(ByteBuffer)]
    ///                accepted; not moved
    /// @param arrival the arrival time
    /// @return whether the indication was handled, delivered or dropped as malformed; `false` when it must be
    ///         decoded
    /// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
    boolean onDataIndication(ByteBuffer packet, long arrival) {
        var start = packet.position();
        var end = start + StunMessage.HEADER_LENGTH + (packet.getShort(start + 2) & 0xFFFF);
        var offset = start + StunMessage.HEADER_LENGTH;
        InetSocketAddress peer = null;
        var dataStart = -1;
        var dataLength = 0;
        while (offset + 4 <= end) {
            var type = packet.getShort(offset) & 0xFFFF;
            var length = packet.getShort(offset + 2) & 0xFFFF;
            var value = offset + 4;
            if (value + length > end) {
                return false;
            }
            switch (type) {
                case XorPeerAddress.TYPE -> {
                    if (peer == null) {
                        peer = xorPeerAddress(packet, start, value, length);
                        if (peer == null) {
                            return false;
                        }
                    }
                }
                case StunAttribute.Data.TYPE -> {
                    if (dataStart < 0) {
                        dataStart = value;
                        dataLength = length;
                    }
                }
                case StunAttribute.Fingerprint.TYPE -> {
                    if (length != 4 || value + 4 != end) {
                        return false;
                    }
                    var crc = new CRC32();
                    crc.update(packet.slice(start, offset - start));
                    if ((crc.getValue() ^ StunAttribute.Fingerprint.XOR) != (packet.getInt(value) & 0xFFFFFFFFL)) {
                        return true;
                    }
                }
                default -> {
                    return false;
                }
            }
            offset = value + ((length + 3) & ~3);
        }
        if (peer != null && !permitted(peer)) {
            unpermittedIndications.incrementAndGet();
            return true;
        }
        var current = receiver;
        if (peer != null && dataStart >= 0 && current != null) {
            deliver(current, peer, packet.slice(dataStart, dataLength), arrival);
        }
        return true;
    }

    /// {@return the address of an `XOR-PEER-ADDRESS` value, or `null` when it is malformed}
    ///
    /// The last IPv4 peer is kept and handed out again while datagrams keep coming from it, so a relayed stream from
    /// one peer allocates no address per packet.
    ///
    /// @param packet the message
    /// @param start  the offset of the message header, whose transaction id masks an IPv6 address
    /// @param value  the offset of the attribute value, whose `length` bytes lie within the message
    /// @param length the length of the value; anything but the 8 bytes of an IPv4 address or the 20 of an IPv6 one
    ///               is malformed, and is not read
    private InetSocketAddress xorPeerAddress(ByteBuffer packet, int start, int value, int length) {
        if (length != 8 && length != 20) {
            return null;
        }
        var family = packet.get(value + 1);
        var port = (packet.getShort(value + 2) & 0xFFFF) ^ (StunMessage.MAGIC_COOKIE >>> 16);
        if (family == 0x01 && length == 8) {
            var address = packet.getInt(value + 4) ^ StunMessage.MAGIC_COOKIE;
            var key = ((long) port << 32) | (address & 0xFFFFFFFFL);
            var cached = lastPeer;
            if (cached != null && cached.key() == key) {
                return cached.address();
            }
            var bytes = new byte[]{(byte) (address >>> 24), (byte) (address >>> 16), (byte) (address >>> 8),
                    (byte) address};
            InetSocketAddress decoded;
            try {
                decoded = new InetSocketAddress(InetAddress.getByAddress(bytes), port);
            } catch (java.net.UnknownHostException exception) {
                return null;
            }
            lastPeer = new DecodedPeer(key, decoded);
            return decoded;
        }
        if (family == 0x02 && length == 20) {
            var bytes = new byte[16];
            for (var index = 0; index < 16; index++) {
                bytes[index] = (byte) (packet.get(value + 4 + index) ^ packet.get(start + 4 + index));
            }
            try {
                // InetAddress.getByAddress would turn an IPv4-mapped address into an Inet4Address, losing the family
                return new InetSocketAddress(Inet6Address.getByAddress(null, bytes, -1), port);
            } catch (java.net.UnknownHostException exception) {
                return null;
            }
        }
        return null;
    }

    /// Delivers a Data indication from the server, or counts the ICMP error it reports instead of data; one whose
    /// peer has no permission is dropped either way (RFC 8656 section 12.6).
    void onDataIndication(StunMessage indication, long arrival) {
        var peer = indication.attribute(XorPeerAddress.class);
        if (peer.isPresent() && !permitted(peer.get().address())) {
            unpermittedIndications.incrementAndGet();
            return;
        }
        var icmp = indication.attribute(StunAttribute.Icmp.class);
        if (icmp.isPresent()) {
            if (peer.isPresent()) {
                lastIcmpError = new TurnIcmpError(peer.get().address(), icmp.get().icmpType(), icmp.get().icmpCode(),
                        icmp.get().errorData());
                icmpErrors.incrementAndGet();
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, () -> "the TURN relay reported " + lastIcmpError);
                }
            }
            return;
        }
        var data = indication.attribute(StunAttribute.Data.class);
        var current = receiver;
        if (peer.isPresent() && data.isPresent() && current != null) {
            deliver(current, peer.get().address(), data.get().value(), arrival);
        }
    }

    /// Hands a datagram to the receiver, logging what it throws, and clears an interrupt status it left set on the
    /// client's reading thread.
    ///
    /// The library never interrupts that thread (closing the client closes its link instead), so an interrupt status
    /// there is one the receiver left set, which would make the next read throw and fail the allocation.
    private void deliver(TurnDataReceiver current, InetSocketAddress peer, ByteBuffer data, long arrival) {
        try {
            current.receive(peer, data, arrival);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the TURN data receiver failed", exception);
            }
        } finally {
            Thread.interrupted();
        }
    }

    /// Marks the allocation unusable and wakes the refresh timer so it ends.
    ///
    /// The mark is written under [#lock], which the refresh timer holds from its last check of the mark until it
    /// waits, so the wake-up is never lost between the two.
    void markFailed() {
        lock.lock();
        try {
            active = false;
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Deletes the allocation on the server with a zero-lifetime Refresh, waiting at most the close timeout.
    void deallocate() {
        if (!active) {
            return;
        }
        markFailed();
        try {
            client.transact(StunMethod.REFRESH, List.of(new StunAttribute.Lifetime(Duration.ZERO)), timers.closeTimeout());
        } catch (IOException _) {
            // The server deletes the allocation when its lifetime runs out anyway.
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
        }
    }

    /// Runs the refresh timer until the allocation fails or is closed.
    ///
    /// An allocation whose lifetime ran out is failed by its last refresh, the retry [#retryOrFail(IOException)]
    /// schedules no later than the expiry, so the loop runs on past [#isActive()] turning `false` until then.
    void refreshLoop() {
        while (running()) {
            List<InetAddress> duePermissions;
            List<Integer> dueChannels;
            boolean dueAllocation;
            lock.lock();
            try {
                if (!running()) {
                    return;
                }
                var now = clock.nanos();
                var next = refreshAt;
                for (var due : permissions.values()) {
                    next = Math.min(next, due);
                }
                for (var due : channelRefreshes.values()) {
                    next = Math.min(next, due);
                }
                if (next - now > 0) {
                    changed.awaitNanos(next - now);
                    continue;
                }
                dueAllocation = refreshAt - now <= 0;
                duePermissions = permissions.entrySet().stream().filter(entry -> entry.getValue() - now <= 0).map(Map.Entry::getKey).toList();
                dueChannels = channelRefreshes.entrySet().stream().filter(entry -> entry.getValue() - now <= 0).map(Map.Entry::getKey).toList();
            } catch (InterruptedException exception) {
                return;
            } finally {
                lock.unlock();
            }
            try {
                if (dueAllocation) {
                    refreshAllocation();
                }
                if (!duePermissions.isEmpty()) {
                    refreshPermissions(duePermissions);
                }
                for (var channel : dueChannels) {
                    refreshChannel(channel);
                }
            } catch (InterruptedException exception) {
                return;
            }
        }
    }

    /// {@return whether the allocation is neither failed nor closed, whether or not its lifetime ran out}
    private boolean running() {
        return active && !client.isClosed();
    }

    /// Refreshes the allocation, failing it when the server reports it gone or it expired unrefreshed.
    private void refreshAllocation() throws InterruptedException {
        var trace = Diagnostics.turnAllocation(client.logContext(), client.server().toUri().toString(), "REFRESH");
        try {
            var attributes = options.lifetime()
                    .<List<StunAttribute>>map(value -> List.of(new StunAttribute.Lifetime(value)))
                    .orElse(List.of());
            // the server deletes the allocation when its lifetime runs out, so a refresh is no longer worth waiting for
            // once it has
            var remaining = expiresAt - clock.nanos();
            if (remaining <= 0) {
                throw new TurnException("the TURN allocation expired before it could be refreshed");
            }
            var timeout = remaining < REFRESH_TIMEOUT.toNanos() ? Duration.ofNanos(remaining) : REFRESH_TIMEOUT;
            var response = client.transact(StunMethod.REFRESH, attributes, timeout);
            requireSuccess(response, "Refresh");
            var granted = response.attribute(StunAttribute.Lifetime.class).map(StunAttribute.Lifetime::lifetime).orElse(lifetime());
            if (granted.isZero()) {
                // RFC 8656 section 7.3: a zero lifetime deletes the allocation, and this client never asks for one
                // in a refresh, so the server has dropped it
                markFailed();
                trace.expired(null);
                return;
            }
            setLifetime(granted);
            trace.succeeded(granted, null);
        } catch (TurnException exception) {
            trace.failed(exception.errorCode().orElse(0), exception);
            if (exception.errorCode().orElse(0) == ErrorCode.ALLOCATION_MISMATCH) {
                markFailed();
                Diagnostics.turnAllocation(client.logContext(), client.server().toUri().toString(), "REFRESH")
                        .expired(null);
                return;
            }
            retryOrFail(exception);
        } catch (IOException exception) {
            trace.failed(0, exception);
            retryOrFail(exception);
        }
    }

    /// Schedules another refresh soon, or fails the allocation if it already expired.
    private void retryOrFail(IOException exception) {
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "TURN allocation refresh failed", exception);
        }
        lock.lock();
        try {
            var now = clock.nanos();
            if (expiresAt - now <= 0) {
                active = false;
                Diagnostics.turnAllocation(client.logContext(), client.server().toUri().toString(), "REFRESH")
                        .expired(exception);
                return;
            }
            refreshAt = now + Math.min(RETRY_NANOS, expiresAt - now);
        } finally {
            lock.unlock();
        }
    }

    /// Refreshes permissions, retrying soon after a failure the server may get over and dropping the ones it refuses
    /// for good (403 Forbidden, 443 Peer Address Family Mismatch), each peer asked about alone so one refused peer
    /// does not cost the others theirs.
    private void refreshPermissions(List<InetAddress> peers) throws InterruptedException {
        try {
            createPermissions(peers, REFRESH_TIMEOUT);
        } catch (TurnException exception) {
            if (!isPermanent(exception)) {
                retryPermissions(peers);
            } else if (peers.size() > 1) {
                for (var peer : peers) {
                    refreshPermissions(List.of(peer));
                }
            } else {
                dropPermission(peers.getFirst());
            }
        } catch (IOException exception) {
            retryPermissions(peers);
        } catch (IllegalArgumentException exception) {
            // a challenge answered while the request was retried brought credentials too long for it to fit
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "a TURN permission refresh did not fit in a STUN message", exception);
            }
            retryPermissions(peers);
        }
    }

    /// Schedules the refresh of permissions again soon.
    private void retryPermissions(List<InetAddress> peers) {
        lock.lock();
        try {
            var due = clock.nanos() + RETRY_NANOS;
            peers.forEach(peer -> permissions.computeIfPresent(peer, (_, _) -> due));
        } finally {
            lock.unlock();
        }
    }

    /// Forgets the permission of a peer the server refused, and the channels bound to its address, which share it.
    private void dropPermission(InetAddress peer) {
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "the TURN server refused to refresh the permission of a peer; it is dropped");
        }
        lock.lock();
        try {
            permissions.remove(peer);
            for (var entry : List.copyOf(peersByChannel.entrySet())) {
                if (entry.getValue().getAddress().equals(peer)) {
                    unbind(entry.getKey());
                }
            }
        } finally {
            lock.unlock();
        }
    }

    /// Forgets a channel binding, so datagrams to its peer go out as Send indications again; the caller holds
    /// [#lock].
    private void unbind(int channel) {
        channelRefreshes.remove(channel);
        var peer = peersByChannel.remove(channel);
        if (peer != null) {
            channelsByPeer.remove(peer, channel);
            unboundChannels.put(peer, channel);
        }
    }

    /// {@return whether a refused refresh would be refused again: 400 Bad Request, 403 Forbidden or 443 Peer Address
    /// Family Mismatch}
    private static boolean isPermanent(TurnException exception) {
        var code = exception.errorCode().orElse(0);
        return code == ErrorCode.BAD_REQUEST || code == ErrorCode.FORBIDDEN || code == ErrorCode.PEER_ADDRESS_FAMILY_MISMATCH;
    }

    /// Refreshes one channel binding, retrying soon when it fails, and unbinding it when the server refuses it for good:
    /// datagrams to the peer then go out as Send indications.
    private void refreshChannel(int channel) throws InterruptedException {
        var peer = peersByChannel.get(channel);
        if (peer == null) {
            return;
        }
        long due;
        try {
            sendChannelBind(channel, peer, REFRESH_TIMEOUT);
            due = clock.nanos() + timers.channelRefresh().toNanos();
        } catch (TurnException exception) {
            if (isPermanent(exception)) {
                lock.lock();
                try {
                    unbind(channel);
                } finally {
                    lock.unlock();
                }
                return;
            }
            due = clock.nanos() + RETRY_NANOS;
        } catch (IOException exception) {
            due = clock.nanos() + RETRY_NANOS;
        }
        lock.lock();
        try {
            channelRefreshes.put(channel, due);
        } finally {
            lock.unlock();
        }
    }

    /// Sends a ChannelBind request and fails unless it succeeds.
    private void sendChannelBind(int channel, InetSocketAddress peer, Duration timeout) throws IOException, InterruptedException {
        var response = client.transact(StunMethod.CHANNEL_BIND,
                List.of(new StunAttribute.ChannelNumber(channel), new XorPeerAddress(peer)), timeout);
        requireSuccess(response, "ChannelBind");
    }

    /// Records a granted lifetime and schedules the next refresh, at least [#MIN_REFRESH_NANOS] away.
    ///
    /// @param granted the lifetime the server granted, positive
    private void setLifetime(Duration granted) {
        lock.lock();
        try {
            var now = clock.nanos();
            lifetime = granted;
            expiresAt = now + granted.toNanos();
            var margin = timers.allocationMargin().toNanos();
            var lead = granted.toNanos() > 2 * margin ? granted.toNanos() - margin : granted.toNanos() / 2;
            refreshAt = now + Math.max(MIN_REFRESH_NANOS, lead);
            changed.signalAll();
        } finally {
            lock.unlock();
        }
    }

    /// Fails unless the allocation is active.
    private void ensureActive() throws IOException {
        if (!isActive()) {
            throw new TurnException("the TURN allocation is no longer active");
        }
    }

    /// Fails unless `response` is a success response, with the error code of an error response, failing the allocation
    /// too when the server reports it gone (437 Allocation Mismatch): RFC 8656 has the server answer every request on
    /// a 5-tuple without an allocation that way, whatever the method.
    private void requireSuccess(StunMessage response, String request) throws TurnException {
        if (response.messageClass() == StunClass.SUCCESS_RESPONSE) {
            return;
        }
        var error = response.errorCode();
        if (error.isPresent()) {
            if (error.get().code() == ErrorCode.ALLOCATION_MISMATCH) {
                markFailed();
            }
            throw new TurnException(request + " failed: " + error.get().code() + " " + error.get().reason(), error.get().code());
        }
        throw new TurnException(request + " failed without an error code");
    }

    /// {@return the relayed address and the server}
    @Override
    public String toString() {
        return "TurnAllocation[relayed=" + relayedAddresses + ", server=" + client.server().host() + ", active=" + isActive() + "]";
    }
}
