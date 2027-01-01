package com.github.auties00.parley.harness.trace.ice;

import com.github.auties00.parley.harness.trace.Side;
import com.github.auties00.parley.harness.trace.TraceViolation;
import com.github.auties00.parley.net.MemoryNetworkStack;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.LongSupplier;

/// A monitor of every datagram two ICE agents and their TURN server exchange on a trace's network, which judges the
/// agents by the RFCs' rules on the wire, reading each datagram with [StunWire] and never with Parley's codec.
///
/// It sees each datagram twice: when it is sent ([#sent(MemoryNetworkStack.Sent)]), before the link decides its fate,
/// and each time a copy is delivered ([#delivered(MemoryNetworkStack.Sent)]). A datagram an agent sends through its
/// TURN allocation (a Send indication or ChannelData) is judged as the datagram it carries, from the relayed address
/// to the peer, so the ICE rules apply alike to direct and relayed pairs. What an agent knows is what was delivered
/// to it: a check is valid, consent is fresh and a permission or channel is known only once the answer that says so
/// arrived.
///
/// Every rule is a [Rule] with its source; [#check()] fails with the first rule broken, and [#table()] lists how many
/// times each rule judged something and how many times it was broken. The monitor is told what only the API knows:
/// the credentials of each ICE generation ([#credentials(Side, String, String)]), the local candidates each agent
/// gathered ([#localCandidate(Side, String, InetSocketAddress, long)]), the operations that disturb the network
/// ([#disturbance(String)]), a role set through the API ([#roleSet(Side, String)]), an agent that closed
/// ([#closed(Side)]), a regathering ([#epoch(Side)]), a restart of the TURN server ([#serverRestarted()]). It tells
/// the API's judges what the wire shows: the application datagrams each side put on it
/// ([#dataOnWire(Side, byte\[\])]), the freshest consent a side holds on a 5-tuple
/// ([#lastConsent(Side, InetSocketAddress, InetSocketAddress)]) and the last check a side sent, which an attacker on
/// the path reads ([#lastCheck(Side)]).
public final class IceWireMonitor {
    /// A rule the monitor judges.
    public enum Rule {
        STUN_DECODES("stun.decodes", "RFC 8489 5, 14.5, 14.7; RFC 8656 12.4, 12.5"),
        CHECK_AUTH("ice.check-auth", "RFC 8445 7.1.1, 7.1.3, 7.2.2, 7.2.4 (USERNAME RFRAG:LFRAG, MESSAGE-INTEGRITY "
                + "under the peer's password, PRIORITY, one role attribute, FINGERPRINT)"),
        CHECK_PRIORITY("ice.check-priority", "RFC 8445 7.1.1 (PRIORITY is the priority of the local candidate computed "
                + "with the peer-reflexive type preference), 5.1.2.2 (that type preference is one for every "
                + "peer-reflexive candidate, differs from the host, server-reflexive and relayed ones and is higher "
                + "than the server-reflexive one)"),
        RESPONSE_AUTH("ice.response-auth", "RFC 8445 7.3, 7.3.1.2; RFC 8489 9.1.3 (MESSAGE-INTEGRITY under the "
                + "request's key, FINGERPRINT, XOR-MAPPED-ADDRESS equal to the request's source as seen)"),
        SYMMETRIC("ice.symmetric", "RFC 8445 7.2.5.2.1 (a response leaves from where the request was sent)"),
        PACING("ice.pacing", "RFC 8445 6.1.4.2, 14.2 (a new check every Ta; the default Ta, which an agent SHOULD "
                + "use, is 50 ms)"),
        RETRANSMISSION("ice.retransmission", "RFC 8445 14.3 (RTO at least 500 ms); RFC 8489 6.2.1 (doubling, at most "
                + "Rc = 7 requests)"),
        CONSENT_ONCE("consent.once", "RFC 7675 5.1 (each consent request is transmitted once only)"),
        CONSENT_INTERVAL("consent.interval", "RFC 7675 5.1 (4 to 6 s, never less than 4 s)"),
        CONSENT_RANDOMIZED("consent.randomized", "RFC 7675 5.1 (each interval MUST be randomized from 0.8 to 1.2 times "
                + "the 5 s period: not all within 2 % of their median)"),
        CONSENT_SPREAD("consent.spread", "RFC 7675 5.1 (each interval MUST be randomized from 0.8 to 1.2 times the "
                + "5 s period: 20 or more intervals span at least 0.8 s of the 2 s range)"),
        CONSENT_DATA("consent.data", "RFC 7675 5.1 (no data before consent; cease 30 s after the last response)"),
        CONSENT_LOST("consent.lost-credentials", "RFC 7675 5.1 (after consent is lost the same credentials are never "
                + "used on the 5-tuple again)"),
        ROLE_CONFLICT("ice.role-conflict", "RFC 8445 7.3.1.1 (487 exactly when the responder keeps its role by the "
                + "tie-breakers)"),
        ROLE_SWITCH("ice.role-switch", "RFC 8445 7.2.5.1 (after a 487 the agent switches role and changes its "
                + "tie-breaker)"),
        ROLE_APPLIED("ice.role-applied", "RFC 8445 7.1.3 (a check carries ICE-CONTROLLING when the agent is "
                + "controlling, ICE-CONTROLLED when it is controlled): the first check after the application set a "
                + "role, with no role conflict between, claims that role"),
        BAD_PORT("ice.bad-port", "Fetch Standard, port blocking (documented contract: IceAgent checks no candidate on "
                + "a bad port, pending the owner's approval)"),
        TURN_AUTH("turn.auth", "RFC 8489 9.2.4, 9.2.5 (USERNAME, REALM, a NONCE the server issued, "
                + "MESSAGE-INTEGRITY under the long-term key)"),
        TURN_401("turn.401-unchanged", "RFC 8489 9.2.5 (no retry after a 401 without changing the credentials)"),
        TURN_438("turn.438-retry", "RFC 8489 9.2.5 (retry with the new NONCE of a 438; the stale one never again)"),
        TURN_PERMISSION("turn.permission", "RFC 8656 9, 11.1 (a permission is installed for every peer the client "
                + "sends to; it lasts 300 s)"),
        TURN_CHANNEL("turn.channel", "RFC 8656 12, 12.5 (ChannelData only on a bound channel, 0x4000-0x4FFF, "
                + "bound for 600 s)"),
        TURN_LIFETIME("turn.allocation-lifetime", "RFC 8656 8 (refresh an allocation before it expires)"),
        TURN_DEALLOCATE("turn.close-deallocates", "W3C webrtc-pc, close the connection (destroy the ICE agent, "
                + "releasing any relevant resources such as TURN permissions); RFC 8656 8 (a Refresh with "
                + "LIFETIME 0 deletes the allocation)"),
        CLOSE_QUIET("ice.close-quiet", "W3C webrtc-pc, close the connection (destroy the ICE agent, abruptly ending "
                + "any active ICE processing)");

        private final String id;
        private final String source;

        Rule(String id, String source) {
            this.id = id;
            this.source = source;
        }

        /// {@return the check's name, as violations and the table name it}
        public String id() {
            return id;
        }

        /// {@return where the rule comes from}
        public String source() {
            return source;
        }
    }

    /// The ports of the Fetch Standard's bad port list, from the commit snapshot
    /// `fetch.spec.whatwg.org/commit-snapshots/a6bf6049c21a475a4eb11e747021201174f1d683/`, section "port blocking".
    public static final Set<Integer> FETCH_BAD_PORTS = Set.of(0, 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25,
            37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137,
            139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587,
            601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666,
            6667, 6668, 6669, 6679, 6697, 10080);

    /// Ta, RFC 8445 section 14.2: 50 ms.
    static final long TA_NANOS = 50_000_000L;

    /// The smallest RTO, RFC 8445 section 14.3: 500 ms.
    static final long MIN_RTO_NANOS = 500_000_000L;

    /// Rc, RFC 8489 section 6.2.1: 7 requests.
    static final int RC = 7;

    /// Consent expiry, RFC 7675 section 5.1: 30 s.
    static final long CONSENT_EXPIRY_NANOS = 30_000_000_000L;

    /// The bounds of a consent interval, RFC 7675 section 5.1: 0.8 and 1.2 times 5 s.
    static final long CONSENT_MIN_NANOS = 4_000_000_000L;
    static final long CONSENT_MAX_NANOS = 6_000_000_000L;

    /// The permission lifetime, RFC 8656 section 9: 300 s.
    static final long PERMISSION_NANOS = 300_000_000_000L;

    /// The channel binding lifetime, RFC 8656 section 12: 600 s.
    static final long CHANNEL_NANOS = 600_000_000_000L;

    /// How long after a 438 the retry with the new nonce must have been sent.
    static final long STALE_RETRY_NANOS = 5_000_000_000L;

    /// The rounding a virtual-time bound allows: one millisecond.
    static final long SLACK_NANOS = 1_000_000L;

    /// How long after a disturbance the consent intervals are not judged: the rebinding probes, the nomination of a
    /// new pair and the fallbacks it may cause are not periodic consent checks.
    static final long SETTLE_AFTER_DISTURBANCE_NANOS = 10_000_000_000L;

    /// How long after the first data on a pair its consent intervals start counting, past the nomination check.
    static final long SETTLE_AFTER_DATA_NANOS = 2_000_000_000L;

    /// The fewest judged consent intervals of a run that must not all lie within [#FIXED_SPREAD] of their median, by
    /// [Rule#CONSENT_RANDOMIZED]: a timer fixed at any value in 4 to 6 s breaks it, while eight intervals uniform over
    /// 4 to 6 s all fall within 2 % (at most 0.24 s) of their median with a probability below `8 * 0.12^7`, about
    /// `3e-6`.
    static final int RANDOMIZED_SAMPLE = 8;

    /// The relative distance from their median within which a run's consent intervals all lying means the timer is not
    /// randomized: 2 %, room for the rounding of a timer that fires on a coarse clock.
    static final double FIXED_SPREAD = 0.02;

    /// The fewest judged consent intervals of a run whose spread [Rule#CONSENT_SPREAD] judges: twenty.
    static final int SPREAD_SAMPLE = 20;

    /// The smallest spread, the longest judged interval less the shortest, that [#SPREAD_SAMPLE] or more consent
    /// intervals randomized over RFC 7675's 0.8 to 1.2 times 5 s must reach: 0.8 s, 0.4 of the 2 s range. For `n`
    /// intervals drawn uniformly over the range, the spread stays below 0.4 of it with probability
    /// `n * 0.4^(n-1) - (n-1) * 0.4^n`: `3.4e-7` at `n = 20`, less for more. A timer randomized over 0.95 to 1.05
    /// times the period spans at most 0.5 s, and any narrower than 0.92 to 1.08 times it less than 0.8 s.
    static final long SPREAD_NANOS = 800_000_000L;

    private final LongSupplier clock;
    private final Function<InetSocketAddress, Side> sides;
    private final InetAddress server;
    private final String turnUser;
    private final String turnRealm;
    private final Map<Side, String> turnPasswords = new EnumMap<>(Side.class);
    private final Map<Side, InetAddress> nats = new EnumMap<>(Side.class);
    private final Set<Side> lite = new HashSet<>();
    private final boolean lossless;
    /// Whether the TURN clients' refreshes run on the trace's clock, so a lapsed permission, channel or allocation is
    /// theirs: `false` under a deterministic scheduler, where the refresher waits on real time (the `net` package
    /// documentation lists it among the timers that keep their own threads), so the expiry rules are not judged.
    private boolean refreshesOnClock;

    private final Map<String, String> passwordsByUfrag = new HashMap<>();
    private final Map<String, Side> sideByUfrag = new HashMap<>();
    private final Map<Rule, long[]> counts = new EnumMap<>(Rule.class);
    private final List<String> violations = new ArrayList<>();
    private final Map<Rule, Integer> violationsByRule = new EnumMap<>(Rule.class);
    private final List<Long> disturbances = new ArrayList<>();
    private final Map<Side, Long> closedAt = new EnumMap<>(Side.class);
    private final Map<Side, Integer> epochs = new EnumMap<>(Side.class);

    /// The checks by transaction id.
    private final Map<String, Check> checks = new HashMap<>();
    /// When a success to a side's check on a tuple under a username first reached the agent: side, local, remote,
    /// username. What reaches an agent at a virtual instant is known to it only at a later one: the trace settles
    /// every reader before the clock moves, but not before another task of the same instant runs.
    private final Map<List<Object>, Long> validated = new HashMap<>();
    /// The last time an authenticated success to the side's check on a tuple was delivered.
    private final Map<Tuple, Long> consent = new HashMap<>();
    /// The consent requests of each tuple and username, by first transmission.
    private final Map<List<Object>, List<Long>> consentRequests = new HashMap<>();
    /// The data each tuple carried, by send time.
    private final Map<Tuple, List<Long>> data = new HashMap<>();
    /// The usernames each tuple's requests carried, with the time of their first use.
    private final Map<Tuple, Map<String, Long>> usernames = new HashMap<>();
    /// The new requests each tuple carried, in order.
    private final Map<Tuple, List<Sending>> requestsByTuple = new HashMap<>();
    /// The times authenticated successes to a side's checks on a tuple reached it, in order.
    private final Map<Tuple, List<Long>> credits = new HashMap<>();
    /// The last time a 487 to a side's check on a tuple reached it: the pair is checked again (RFC 8445 7.2.5.1), so
    /// the requests that follow are connectivity checks, not consent.
    private final Map<Tuple, Long> conflicts = new HashMap<>();
    /// The peer IPs each client address asked a permission for, with the time of the first request.
    private final Map<InetSocketAddress, Map<InetAddress, Long>> askedPermissions = new HashMap<>();
    /// The last pre-validation check each side sent.
    private final Map<Side, Long> lastPaced = new EnumMap<>(Side.class);
    private final Map<Side, RoleModel> roles = new EnumMap<>(Side.class);
    private final List<Long> consentIntervals = new ArrayList<>();
    /// The copies of application datagrams the network delivered toward each side, unwrapped from the TURN server's
    /// Data indications and ChannelData, by content, with the time of each copy.
    private final Map<Side, Map<ByteBuffer, List<Long>>> dataDelivered = new EnumMap<>(Side.class);

    /// The application datagrams each side put on the wire, by content, with how many times: sent directly, or carried
    /// in a Send indication or ChannelData to the TURN server.
    private final Map<Side, Map<ByteBuffer, Long>> dataOnWire = new EnumMap<>(Side.class);
    /// The priorities of each side's local candidates, by the transport address their checks leave from: the base of
    /// a host or reflexive candidate, the relayed address of a relayed one.
    private final Map<Side, Map<InetSocketAddress, Set<Long>>> localPriorities = new EnumMap<>(Side.class);
    /// The type preferences of each side's host, server-reflexive and relayed candidates, by type.
    private final Map<Side, Map<String, Set<Integer>>> typePreferences = new EnumMap<>(Side.class);
    /// The type preference of the first PRIORITY each side's checks carried, which RFC 8445 5.1.2.2 makes one value.
    private final Map<Side, Integer> checkTypePreference = new EnumMap<>(Side.class);
    /// The last new check each side sent directly to an address of the other, as the wire shows it.
    private final Map<Side, ObservedCheck> lastChecks = new EnumMap<>(Side.class);

    /// The TURN requests by transaction id.
    private final Map<String, TurnRequest> turnRequests = new HashMap<>();
    /// The allocations by the client's local address.
    private final Map<InetSocketAddress, Allocation> allocations = new HashMap<>();
    /// The nonces the server issued to each client address.
    private final Map<InetSocketAddress, Set<String>> nonces = new HashMap<>();
    /// The nonces the server declared stale to each client address, from the delivery of the 438.
    private final Map<InetSocketAddress, Map<String, Long>> staleNonces = new HashMap<>();
    /// The 438 answers waiting for their retry: client address, new nonce, deadline.
    private final List<PendingRetry> pendingRetries = new ArrayList<>();
    /// The 401 answers to authenticated requests: client address and method, with the credentials and epoch.
    private final Map<List<Object>, Unauthenticated> refused = new HashMap<>();
    private long unattributed;
    /// The decoded STUN and TURN messages, in order, for the log of a failing trace; at most [#JOURNAL_LIMIT].
    private final List<String> journal = new ArrayList<>();

    /// The most lines of the journal.
    static final int JOURNAL_LIMIT = 4_000;

    /// Creates a monitor.
    ///
    /// @param clock      the trace's virtual clock
    /// @param sides      the side of an agent's address (private, public or a NAT's), or `null` for none
    /// @param server     the TURN server's address
    /// @param turnUser   the TURN username
    /// @param turnRealm  the TURN realm the server uses
    /// @param lossless   whether no direction of the scenario loses datagrams, a condition of the consent intervals
    public IceWireMonitor(LongSupplier clock, Function<InetSocketAddress, Side> sides, InetAddress server,
                          String turnUser, String turnRealm, boolean lossless) {
        this.clock = clock;
        this.sides = sides;
        this.server = server;
        this.turnUser = turnUser;
        this.turnRealm = turnRealm;
        this.lossless = lossless;
        for (var rule : Rule.values()) {
            counts.put(rule, new long[2]);
        }
        for (var side : Side.values()) {
            roles.put(side, new RoleModel());
            epochs.put(side, 0);
            dataDelivered.put(side, new HashMap<>());
            dataOnWire.put(side, new HashMap<>());
            localPriorities.put(side, new HashMap<>());
            typePreferences.put(side, new HashMap<>());
        }
    }

    /// Records that the clients' TURN refreshes run on the trace's clock, as when real time paces it, so that the
    /// expiry rules of permissions, channels and allocations are judged.
    public synchronized void refreshesOnClock() {
        refreshesOnClock = true;
    }

    /// Records the TURN password an agent was given.
    public synchronized void turnPassword(Side side, String password) {
        turnPasswords.put(side, password);
    }

    /// Records the public address of the NAT a side sits behind.
    public synchronized void nat(Side side, InetAddress publicAddress) {
        nats.put(side, publicAddress);
    }

    /// Records that a side's agent is lite, which obtains no consent (RFC 7675 section 4).
    public synchronized void lite(Side side) {
        lite.add(side);
    }

    /// Records the local credentials of one ICE generation of a side.
    public synchronized void credentials(Side side, String ufrag, String password) {
        passwordsByUfrag.put(ufrag, password);
        sideByUfrag.put(ufrag, side);
    }

    /// Records an operation that disturbs the network or the agents, now.
    public synchronized void disturbance(String what) {
        disturbances.add(now());
    }

    /// Records a role the application gave a side's agent, at its build or through `setRole`, once the call returned:
    /// the side's first new check at a later instant claims it, unless a role conflict came between
    /// ([Rule#ROLE_APPLIED]).
    ///
    /// @param side the side
    /// @param role `controlling` or `controlled`
    public synchronized void roleSet(Side side, String role) {
        var model = roles.get(side);
        model.role = role;
        model.tieBreaker = null;
        model.pending = null;
        model.applied = new Applied(role, now());
    }

    /// Records a local candidate a side's agent gathered, from which the PRIORITY of its checks derives.
    ///
    /// @param side     the side
    /// @param type     the candidate's type as SDP names it: `host`, `srflx`, `prflx` or `relay`
    /// @param base     the transport address its checks leave from: its own for a host or relayed candidate, its base
    ///                 (the related address) for a reflexive one
    /// @param priority its priority
    public synchronized void localCandidate(Side side, String type, InetSocketAddress base, long priority) {
        localPriorities.get(side).computeIfAbsent(base, _ -> new HashSet<>()).add(priority);
        if (!type.equals("prflx")) {
            typePreferences.get(side).computeIfAbsent(type, _ -> new HashSet<>()).add((int) (priority >>> 24));
        }
    }

    /// {@return how many times a side put an application datagram of this content on the wire, directly or through
    /// the TURN server}
    ///
    /// @param side    the sending side
    /// @param content the datagram
    public synchronized long dataOnWire(Side side, byte[] content) {
        return dataOnWire.get(side).getOrDefault(ByteBuffer.wrap(content), 0L);
    }

    /// {@return the last time, strictly before now, an authenticated success to a check of a side on a 5-tuple reached
    /// it: the freshest consent the side holds on the tuple (RFC 7675 section 5.1)}
    ///
    /// @param side   the side
    /// @param local  the tuple's local address, the relayed address of a relayed candidate, or `null` for any local
    ///               address that is not the TURN server's
    /// @param remote the tuple's remote address
    public synchronized OptionalLong lastConsent(Side side, InetSocketAddress local, InetSocketAddress remote) {
        var now = now();
        var best = -1L;
        for (var entry : credits.entrySet()) {
            var tuple = entry.getKey();
            if (tuple.side() != side || !tuple.remote().equals(remote) || (local != null
                    ? !tuple.local().equals(local) : tuple.local().getAddress().equals(server))) {
                continue;
            }
            for (var time : entry.getValue()) {
                if (time < now && time > best) {
                    best = time;
                }
            }
        }
        return best < 0 ? OptionalLong.empty() : OptionalLong.of(best);
    }

    /// {@return the last new check a side sent directly to an address of the other side (its own, or its NAT's), with
    /// its plaintext USERNAME and role attribute, which anyone on the path reads}
    ///
    /// @param sender the side that sent it
    public synchronized Optional<ObservedCheck> lastCheck(Side sender) {
        return Optional.ofNullable(lastChecks.get(sender));
    }

    /// Records that a side regathers (an ICE restart, a network change): a new attempt at its TURN servers.
    public synchronized void epoch(Side side) {
        epochs.merge(side, 1, Integer::sum);
    }

    /// Records that the TURN server lost every allocation.
    public synchronized void serverRestarted() {
        allocations.values().forEach(allocation -> allocation.restarted = true);
    }

    /// Records that a side's agent returned from `close()`, and judges what it left behind.
    public synchronized void closed(Side side) {
        var now = now();
        closedAt.put(side, now);
        disturbances.add(now);
        for (var allocation : allocations.values()) {
            if (allocation.side != side || allocation.restarted) {
                continue;
            }
            // deleted, asked to be, or expired on the server's clock: nothing of it outlives the agent
            var gone = allocation.deleted || allocation.deleteSent || refreshesOnClock && allocation.expires <= now;
            judge(Rule.TURN_DEALLOCATE, gone, () -> "the allocation of " + allocation.client
                    + " (relayed " + allocation.relayed + ") was alive when close returned and no Refresh with "
                    + "LIFETIME 0 was sent for it");
        }
    }

    private long now() {
        return clock.getAsLong();
    }

    /// Takes one datagram as it is sent.
    ///
    /// @param sent the datagram, with its sender's address before any NAT
    public synchronized void sent(MemoryNetworkStack.Sent sent) {
        var now = now();
        record("send", sent);
        if (sent.from().getAddress().equals(server)) {
            if (sent.from().getPort() == TraceTurnServer.PORT) {
                serverSent(sent.bytes(), now);
            }
            return;
        }
        var side = sides.apply(sent.from());
        if (side == null) {
            unattributed++;
            return;
        }
        var closed = closedAt.get(side);
        judge(Rule.CLOSE_QUIET, closed == null, () -> side + " sent " + sent.bytes().length + " bytes from "
                + sent.from() + " to " + sent.to() + " " + millis(now - closed) + " ms after its agent closed");
        countData(side, sent.to(), sent.bytes());
        if (sent.to().getAddress().equals(server) && sent.to().getPort() == TraceTurnServer.PORT) {
            toServer(side, sent.from(), sent.bytes(), now);
        } else {
            logical(side, sent.from(), sent.to(), sent.bytes(), now);
        }
    }

    /// Takes one copy of a datagram as a link delivers it.
    ///
    /// @param delivered the datagram
    public synchronized void delivered(MemoryNetworkStack.Sent delivered) {
        var now = now();
        record("recv", delivered);
        byte[] inner = delivered.bytes();
        if (delivered.from().getAddress().equals(server) && delivered.from().getPort() == TraceTurnServer.PORT) {
            if (StunWire.isChannelRange(inner)) {
                try {
                    inner = StunWire.channelPayload(inner);
                } catch (StunWire.Malformed malformed) {
                    return;
                }
            } else {
                StunWire.Message message;
                try {
                    message = StunWire.decode(inner);
                } catch (StunWire.Malformed malformed) {
                    return;
                }
                var request = turnRequests.get(message.transaction());
                if (request != null) {
                    turnResponseDelivered(request, message, now);
                    return;
                }
                if (message.messageClass() != StunWire.INDICATION || message.method() != StunWire.DATA) {
                    return;
                }
                var payload = message.first(StunWire.DATA_ATTRIBUTE);
                if (payload.isEmpty()) {
                    return;
                }
                inner = payload.get().value();
            }
        }
        if (!StunWire.isStunRange(inner)) {
            var side = sides.apply(delivered.to());
            if (side != null && inner.length > 0 && !StunWire.isChannelRange(inner)) {
                dataDelivered.get(side).computeIfAbsent(ByteBuffer.wrap(inner.clone()), _ -> new ArrayList<>())
                        .add(now);
            }
            return;
        }
        StunWire.Message message;
        try {
            message = StunWire.decode(inner);
        } catch (StunWire.Malformed malformed) {
            return;
        }
        if (message.messageClass() != StunWire.SUCCESS && message.messageClass() != StunWire.ERROR) {
            return;
        }
        var check = checks.get(message.transaction());
        if (check == null || message.method() != StunWire.BINDING) {
            return;
        }
        if (!StunWire.integrityValid(message, check.key).orElse(false)) {
            return;
        }
        if (message.messageClass() == StunWire.SUCCESS) {
            validated.putIfAbsent(Arrays.asList(check.side, check.tuple.local(), check.tuple.remote(), check.username),
                    now);
            consent.merge(check.tuple, now, Math::max);
            credits.computeIfAbsent(check.tuple, _ -> new ArrayList<>()).add(now);
        } else if (message.errorCode() == 487 && check.roleAttribute != null) {
            conflicts.put(check.tuple, now);
            var model = roles.get(check.side);
            // the conflict may switch the role the application set, which ice.role-switch judges from here
            model.applied = null;
            // RFC 8445 7.2.5.1: the agent ends in the role opposite to the one its request claimed; one that still
            // held that role switches now and changes its tie-breaker, one that already switched keeps it
            var switching = model.role != null && model.role.equals(check.roleAttribute);
            model.role = opposite(check.roleAttribute);
            model.pending = new PendingSwitch(model.role, switching ? check.tieBreaker : null, now,
                    !check.preValidation);
            if (switching) {
                model.tieBreaker = null;
            }
        }
    }

    /// Counts the application datagram a side put on the wire, directly or in a Send indication or ChannelData to the
    /// TURN server, whatever the state of the allocation.
    private void countData(Side side, InetSocketAddress to, byte[] bytes) {
        var payload = bytes;
        if (to.getAddress().equals(server) && to.getPort() == TraceTurnServer.PORT) {
            try {
                if (StunWire.isChannelRange(bytes)) {
                    payload = StunWire.channelPayload(bytes);
                } else if (StunWire.isStunRange(bytes)) {
                    var message = StunWire.decode(bytes);
                    var data = message.first(StunWire.DATA_ATTRIBUTE);
                    if (message.messageClass() != StunWire.INDICATION || message.method() != StunWire.SEND
                            || data.isEmpty()) {
                        return;
                    }
                    payload = data.get().value();
                } else {
                    return;
                }
            } catch (StunWire.Malformed malformed) {
                return;
            }
        }
        if (payload.length == 0 || StunWire.isStunRange(payload) || StunWire.isChannelRange(payload)) {
            return;
        }
        dataOnWire.get(side).merge(ByteBuffer.wrap(payload.clone()), 1L, Long::sum);
    }

    /// Journals a datagram that is STUN or ChannelData: its kind, addresses and a summary of the message.
    private void record(String kind, MemoryNetworkStack.Sent sent) {
        if (journal.size() >= JOURNAL_LIMIT) {
            return;
        }
        var bytes = sent.bytes();
        String summary;
        if (StunWire.isChannelRange(bytes)) {
            summary = "ChannelData 0x" + Integer.toHexString(StunWire.channel(bytes)) + " " + bytes.length + "B";
        } else if (StunWire.isStunRange(bytes)) {
            try {
                var message = StunWire.decode(bytes);
                var text = new StringBuilder(message.toString());
                message.text(StunWire.USERNAME).ifPresent(value -> text.append(" user=").append(value));
                message.text(StunWire.NONCE).ifPresent(value -> text.append(" nonce=").append(value));
                if (message.messageClass() == StunWire.ERROR) {
                    text.append(" code=").append(message.errorCode());
                }
                message.xorAddress(StunWire.XOR_PEER_ADDRESS).ifPresent(value -> text.append(" peer=").append(value));
                message.u32(StunWire.LIFETIME).ifPresent(value -> text.append(" lifetime=").append(value));
                message.channelNumber().ifPresent(value -> text.append(" channel=0x")
                        .append(Integer.toHexString(value)));
                if (message.has(StunWire.ICE_CONTROLLING)) {
                    text.append(" controlling=").append(message.tieBreaker(StunWire.ICE_CONTROLLING).orElse("?"));
                }
                if (message.has(StunWire.ICE_CONTROLLED)) {
                    text.append(" controlled=").append(message.tieBreaker(StunWire.ICE_CONTROLLED).orElse("?"));
                }
                if (message.has(StunWire.USE_CANDIDATE)) {
                    text.append(" use-candidate");
                }
                message.first(StunWire.DATA_ATTRIBUTE).ifPresent(data -> {
                    if (StunWire.isStunRange(data.value())) {
                        try {
                            text.append(" [").append(StunWire.decode(data.value())).append(']');
                        } catch (StunWire.Malformed malformed) {
                            text.append(" [malformed]");
                        }
                    } else {
                        text.append(" [").append(data.value().length).append("B data]");
                    }
                });
                summary = text.toString();
            } catch (StunWire.Malformed malformed) {
                summary = "malformed STUN: " + malformed.getMessage();
            }
        } else {
            return;
        }
        journal.add(String.format("%12.6f %s %s -> %s %s", now() / 1e9, kind, sent.from(), sent.to(), summary));
    }

    /// {@return the journal of decoded messages}
    public synchronized List<String> journal() {
        return List.copyOf(journal);
    }

    /// A datagram of a side between its agent and the TURN server's port.
    private void toServer(Side side, InetSocketAddress local, byte[] bytes, long now) {
        if (StunWire.isChannelRange(bytes)) {
            byte[] payload;
            try {
                payload = StunWire.channelPayload(bytes);
            } catch (StunWire.Malformed malformed) {
                judge(Rule.STUN_DECODES, false, () -> side + " sent malformed ChannelData: " + malformed.getMessage());
                return;
            }
            judge(Rule.STUN_DECODES, true, null);
            var allocation = allocations.get(local);
            var channelNumber = StunWire.channel(bytes);
            if (allocation == null || allocation.restarted) {
                judge(Rule.TURN_CHANNEL, allocation != null, () -> side + " sent ChannelData on channel 0x"
                        + Integer.toHexString(channelNumber) + " from " + local + ", which has no allocation");
                return;
            }
            judgeLifetime(side, allocation, "ChannelData", now);
            var channel = allocation.channels.get(channelNumber);
            var bound = channel != null && channel.delivered && (!refreshesOnClock
                    || now < channel.boundAt + CHANNEL_NANOS);
            judge(Rule.TURN_CHANNEL, bound, () -> side + " sent ChannelData on channel 0x"
                    + Integer.toHexString(channelNumber) + (channel == null ? ", which no ChannelBind success bound"
                    : channel.delivered ? ", whose binding expired " + millis(now - channel.boundAt - CHANNEL_NANOS)
                    + " ms ago" : " before the ChannelBind success reached it"));
            if (channel != null) {
                judgePermission(side, allocation, channel.peer, "ChannelData", now);
                logical(side, allocation.relayed, channel.peer, payload, now);
            }
            return;
        }
        if (!StunWire.isStunRange(bytes)) {
            return;
        }
        StunWire.Message message;
        try {
            message = StunWire.decode(bytes);
        } catch (StunWire.Malformed malformed) {
            judge(Rule.STUN_DECODES, false, () -> side + " sent a malformed STUN message to the TURN server: "
                    + malformed.getMessage());
            return;
        }
        judge(Rule.STUN_DECODES, StunWire.fingerprintValid(message).orElse(true), () -> side
                + " sent a wrong FINGERPRINT in " + message);
        if (message.messageClass() == StunWire.INDICATION && message.method() == StunWire.SEND) {
            var allocation = allocations.get(local);
            var peer = message.xorAddress(StunWire.XOR_PEER_ADDRESS);
            var payload = message.first(StunWire.DATA_ATTRIBUTE);
            if (peer.isEmpty() || payload.isEmpty() || allocation == null || allocation.restarted) {
                return;
            }
            judgeLifetime(side, allocation, "a Send indication", now);
            judgePermission(side, allocation, peer.get(), "a Send indication", now);
            logical(side, allocation.relayed, peer.get(), payload.get().value(), now);
            return;
        }
        if (message.messageClass() != StunWire.REQUEST || message.method() == StunWire.BINDING) {
            return;
        }
        turnRequest(side, local, message, now);
    }

    private void judgeLifetime(Side side, Allocation allocation, String what, long now) {
        if (allocation.deleted || allocation.restarted || !refreshesOnClock) {
            return;
        }
        judge(Rule.TURN_LIFETIME, now < allocation.expires, () -> side + " used the allocation of "
                + allocation.client + " with " + what + " " + millis(now - allocation.expires)
                + " ms after it expired without a refresh");
    }

    private void judgePermission(Side side, Allocation allocation, InetSocketAddress peer, String what, long now) {
        var permission = allocation.permissions.get(peer.getAddress());
        var installed = permission != null && permission.delivered && (!refreshesOnClock
                || now < permission.grantedAt + PERMISSION_NANOS);
        var asked = askedPermissions.getOrDefault(allocation.client, Map.of()).get(peer.getAddress());
        judge(Rule.TURN_PERMISSION, installed, () -> side + " sent " + what + " to " + peer + " through "
                + allocation.relayed + (permission == null ? " with no permission for its address ever granted"
                + (asked == null ? " or asked for" : ", " + millis(now - asked) + " ms after it asked for one")
                : !permission.delivered ? " before the permission's success reached it"
                : " " + millis(now - permission.grantedAt - PERMISSION_NANOS) + " ms after its permission, granted at "
                + millis(permission.grantedAt) + " ms, expired"));
    }

    private void turnRequest(Side side, InetSocketAddress local, StunWire.Message message, long now) {
        var transaction = message.transaction();
        var existing = turnRequests.get(transaction);
        if (existing != null) {
            return;
        }
        var username = message.text(StunWire.USERNAME).orElse(null);
        var realm = message.text(StunWire.REALM).orElse(null);
        var nonce = message.text(StunWire.NONCE).orElse(null);
        var authenticated = message.has(StunWire.MESSAGE_INTEGRITY);
        var request = new TurnRequest(side, local, message, now, username, realm, nonce, authenticated,
                epochs.get(side));
        turnRequests.put(transaction, request);
        if (authenticated) {
            var password = turnPasswords.get(side);
            var issued = nonces.getOrDefault(local, Set.of());
            judge(Rule.TURN_AUTH, username != null && realm != null && nonce != null && issued.contains(nonce)
                    && password != null && StunWire.integrityValid(message, StunWire.longTermKey(username, realm,
                    password)).orElse(false), () -> side + " sent " + message + " with USERNAME " + username
                    + ", REALM " + realm + ", NONCE " + nonce + " (issued: " + issued + ") and a MESSAGE-INTEGRITY "
                    + "that does not verify under its long-term key");
            var stale = staleNonces.getOrDefault(local, Map.of());
            judge(Rule.TURN_438, nonce == null || !stale.containsKey(nonce) || stale.get(nonce) >= now,
                    () -> side + " sent " + message
                    + " with the nonce " + nonce + " the server declared stale " + millis(now - stale.get(nonce))
                    + " ms before");
            pendingRetries.removeIf(pending -> pending.client.equals(local) && pending.nonce.equals(nonce));
        }
        var refusal = refused.get(List.of(local, message.method()));
        if (refusal != null && refusal.epoch == epochs.get(side) && refusal.at < now) {
            judge(Rule.TURN_401, !(java.util.Objects.equals(refusal.username, username)
                    && java.util.Objects.equals(refusal.realm, realm)), () -> side + " sent " + message + " again "
                    + "with USERNAME " + username + " and REALM " + realm + " after a 401 to the same credentials");
        }
        var allocation = allocations.get(local);
        if (allocation != null && !allocation.restarted && message.method() != StunWire.ALLOCATE) {
            judgeLifetime(side, allocation, "a " + StunWire.methodName(message.method()) + " request", now);
            if (message.method() == StunWire.REFRESH && message.u32(StunWire.LIFETIME).orElse(-1L) == 0) {
                allocation.deleteSent = true;
            }
        }
        if (message.method() == StunWire.CREATE_PERMISSION || message.method() == StunWire.CHANNEL_BIND) {
            for (var attribute : message.all(StunWire.XOR_PEER_ADDRESS)) {
                StunWire.decodeXorAddress(attribute.value(), message.transactionId()).ifPresent(peer -> askedPermissions
                        .computeIfAbsent(local, _ -> new HashMap<>()).putIfAbsent(peer.getAddress(), now));
            }
        }
        if (message.method() == StunWire.CHANNEL_BIND) {
            var channel = message.channelNumber();
            judge(Rule.TURN_CHANNEL, channel.isPresent() && channel.get() >= 0x4000 && channel.get() <= 0x4FFF,
                    () -> side + " asked to bind channel " + channel.map(Integer::toHexString).orElse("(none)")
                            + ", outside 0x4000-0x4FFF");
        }
    }

    /// A datagram the TURN server sent from its port: an answer to a client.
    private void serverSent(byte[] bytes, long now) {
        if (!StunWire.isStunRange(bytes)) {
            return;
        }
        StunWire.Message message;
        try {
            message = StunWire.decode(bytes);
        } catch (StunWire.Malformed malformed) {
            return;
        }
        var request = turnRequests.get(message.transaction());
        if (request == null) {
            return;
        }
        var local = request.local;
        if (message.messageClass() == StunWire.ERROR) {
            message.text(StunWire.NONCE).ifPresent(nonce -> nonces.computeIfAbsent(local, _ -> new HashSet<>())
                    .add(nonce));
            if (message.errorCode() == 437) {
                var allocation = allocations.get(local);
                if (allocation != null) {
                    allocation.restarted = true;
                }
            }
            return;
        }
        if (message.messageClass() != StunWire.SUCCESS) {
            return;
        }
        switch (request.message.method()) {
            case StunWire.ALLOCATE -> {
                var relayed = message.xorAddress(StunWire.XOR_RELAYED_ADDRESS);
                var lifetime = message.u32(StunWire.LIFETIME).orElse(TraceTurnServer.DEFAULT_LIFETIME_SECONDS);
                if (relayed.isPresent()) {
                    var existing = allocations.get(local);
                    if (existing == null || !existing.relayed.equals(relayed.get()) || existing.restarted
                            || existing.deleted) {
                        allocations.put(local, new Allocation(request.side, local, relayed.get(),
                                now + lifetime * 1_000_000_000L));
                    }
                }
            }
            case StunWire.REFRESH -> {
                var allocation = allocations.get(local);
                var lifetime = message.u32(StunWire.LIFETIME).orElse(TraceTurnServer.DEFAULT_LIFETIME_SECONDS);
                if (allocation != null) {
                    if (lifetime == 0) {
                        allocation.deleted = true;
                    } else {
                        allocation.expires = now + lifetime * 1_000_000_000L;
                    }
                }
            }
            case StunWire.CREATE_PERMISSION -> {
                var allocation = allocations.get(local);
                if (allocation != null) {
                    for (var attribute : request.message.all(StunWire.XOR_PEER_ADDRESS)) {
                        StunWire.decodeXorAddress(attribute.value(), request.message.transactionId())
                                .ifPresent(peer -> grant(allocation, peer.getAddress(), request.transaction(), now));
                    }
                }
            }
            case StunWire.CHANNEL_BIND -> {
                var allocation = allocations.get(local);
                var channel = request.message.channelNumber();
                var peer = request.message.xorAddress(StunWire.XOR_PEER_ADDRESS);
                if (allocation != null && channel.isPresent() && peer.isPresent()) {
                    var existing = allocation.channels.get(channel.get());
                    var binding = new Channel(peer.get(), now, request.transaction(), existing != null
                            && existing.delivered && existing.peer.equals(peer.get()));
                    allocation.channels.put(channel.get(), binding);
                    grant(allocation, peer.get().getAddress(), request.transaction(), now);
                }
            }
            default -> {
            }
        }
    }

    private void grant(Allocation allocation, InetAddress peer, String transaction, long now) {
        var existing = allocation.permissions.get(peer);
        // a refresh keeps what the client already knew: the permission it was told about stays installed
        var known = existing != null && existing.delivered && now < existing.grantedAt + PERMISSION_NANOS;
        allocation.permissions.put(peer, new Permission(now, transaction, known));
    }

    private void turnResponseDelivered(TurnRequest request, StunWire.Message message, long now) {
        var local = request.local;
        if (message.messageClass() == StunWire.SUCCESS) {
            var allocation = allocations.get(local);
            if (allocation == null) {
                return;
            }
            for (var permission : allocation.permissions.values()) {
                if (permission.transaction.equals(request.transaction())) {
                    permission.delivered = true;
                }
            }
            for (var channel : allocation.channels.values()) {
                if (channel.transaction.equals(request.transaction())) {
                    channel.delivered = true;
                }
            }
            return;
        }
        if (message.messageClass() != StunWire.ERROR) {
            return;
        }
        var code = message.errorCode();
        if (code == 401 && request.authenticated) {
            // the refusal opens the judgement; a retry with the same credentials breaks it
            judge(Rule.TURN_401, true, null);
            refused.put(List.of(local, request.message.method()), new Unauthenticated(request.username,
                    request.realm, request.epoch, now));
        }
        if (code == 438) {
            var fresh = message.text(StunWire.NONCE);
            if (request.nonce != null) {
                staleNonces.computeIfAbsent(local, _ -> new HashMap<>()).putIfAbsent(request.nonce, now);
            }
            fresh.ifPresent(nonce -> pendingRetries.add(new PendingRetry(request.side, local, nonce,
                    request.message.method(), now + STALE_RETRY_NANOS, request.epoch)));
        }
    }

    /// A datagram an agent sent, direct or carried through its allocation, from `local` to `remote`.
    private void logical(Side side, InetSocketAddress local, InetSocketAddress remote, byte[] bytes, long now) {
        judge(Rule.BAD_PORT, !FETCH_BAD_PORTS.contains(remote.getPort()), () -> side + " sent " + bytes.length
                + " bytes from " + local + " to " + remote + ", a port of the Fetch bad port list");
        var tuple = new Tuple(side, local, remote);
        if (!StunWire.isStunRange(bytes)) {
            if (StunWire.isChannelRange(bytes) || bytes.length == 0) {
                return;
            }
            data.computeIfAbsent(tuple, _ -> new ArrayList<>()).add(now);
            if (lite.contains(side)) {
                return;
            }
            var last = consent.get(tuple);
            judge(Rule.CONSENT_DATA, last != null && now - last <= CONSENT_EXPIRY_NANOS + SLACK_NANOS, () -> side
                    + " sent " + bytes.length + " bytes of data from " + local + " to " + remote
                    + (last == null ? " before any response to its checks on the pair reached it"
                    : ", " + millis(now - last) + " ms after the last response to its checks reached it"));
            return;
        }
        StunWire.Message message;
        try {
            message = StunWire.decode(bytes);
        } catch (StunWire.Malformed malformed) {
            judge(Rule.STUN_DECODES, false, () -> side + " sent a malformed STUN message from " + local + " to "
                    + remote + ": " + malformed.getMessage());
            return;
        }
        var fingerprint = StunWire.fingerprintValid(message);
        judge(Rule.STUN_DECODES, fingerprint.orElse(true), () -> side + " sent a wrong FINGERPRINT in " + message);
        if (message.method() != StunWire.BINDING) {
            return;
        }
        switch (message.messageClass()) {
            case StunWire.REQUEST -> request(side, tuple, message, fingerprint.isPresent(), now);
            case StunWire.SUCCESS, StunWire.ERROR -> response(side, tuple, message, fingerprint.isPresent(), now);
            default -> {
            }
        }
    }

    private void request(Side side, Tuple tuple, StunWire.Message message, boolean fingerprint, long now) {
        var transaction = message.transaction();
        var existing = checks.get(transaction);
        if (existing != null && existing.side == side) {
            existing.transmissions.add(now);
            var count = existing.transmissions.size();
            if (existing.preValidation) {
                var gap = now - existing.transmissions.get(count - 2);
                var least = MIN_RTO_NANOS << Math.min(30, count - 2);
                judge(Rule.RETRANSMISSION, count <= RC && gap >= least - SLACK_NANOS, () -> side + " sent check "
                        + transaction + " for the " + count + "th time, " + millis(gap) + " ms after the previous one"
                        + (count > RC ? ", more than Rc = 7 requests" : ", less than " + millis(least) + " ms"));
            }
            return;
        }
        var username = message.text(StunWire.USERNAME).orElse(null);
        var colon = username == null ? -1 : username.indexOf(':');
        var receiverUfrag = colon < 0 ? null : username.substring(0, colon);
        var senderUfrag = colon < 0 ? null : username.substring(colon + 1);
        var password = receiverUfrag == null ? null : passwordsByUfrag.get(receiverUfrag);
        var key = password == null ? new byte[0] : StunWire.shortTermKey(password);
        var controlling = message.has(StunWire.ICE_CONTROLLING);
        var controlled = message.has(StunWire.ICE_CONTROLLED);
        String roleAttribute = controlling && !controlled ? "controlling" : controlled && !controlling ? "controlled"
                : null;
        var tieBreaker = roleAttribute == null ? null : message.tieBreaker(controlling ? StunWire.ICE_CONTROLLING
                : StunWire.ICE_CONTROLLED).orElse(null);
        var sender = senderUfrag == null ? null : sideByUfrag.get(senderUfrag);
        var receiver = receiverUfrag == null ? null : sideByUfrag.get(receiverUfrag);
        var integrity = password != null && StunWire.integrityValid(message, key).orElse(false);
        judge(Rule.CHECK_AUTH, fingerprint && integrity && sender == side && receiver == side.other()
                && message.u32(StunWire.PRIORITY).isPresent() && roleAttribute != null && tieBreaker != null,
                () -> side + " sent check " + transaction + " from " + tuple.local() + " to " + tuple.remote()
                        + " with USERNAME " + username + (fingerprint ? "" : ", no FINGERPRINT")
                        + (integrity ? "" : ", no MESSAGE-INTEGRITY that verifies under the peer's password")
                        + (message.u32(StunWire.PRIORITY).isPresent() ? "" : ", no PRIORITY")
                        + (roleAttribute != null && tieBreaker != null ? "" : ", not exactly one role attribute"));
        var priority = message.u32(StunWire.PRIORITY);
        var bases = localPriorities.get(side).get(tuple.local());
        if (priority.isPresent() && bases != null) {
            judgePriority(side, transaction, tuple, priority.get(), bases);
        }
        // only a check that reaches an address of the other side: one to an attacker's candidate would have the
        // impostor ask the attacker, which answers anything
        if (sender == side && receiver == side.other() && roleAttribute != null
                && sides.apply(tuple.remote()) == receiver) {
            lastChecks.put(side, new ObservedCheck(username, tuple.remote(), roleAttribute, tieBreaker));
        }
        var useCandidate = message.has(StunWire.USE_CANDIDATE);
        var validatedAt = validated.get(Arrays.asList(side, tuple.local(), tuple.remote(), username));
        var preValidation = validatedAt == null || validatedAt >= now;
        var check = new Check(side, tuple, username, key, preValidation, useCandidate, roleAttribute, tieBreaker, now);
        checks.put(transaction, check);
        usernames.computeIfAbsent(tuple, _ -> new HashMap<>()).putIfAbsent(String.valueOf(username), now);
        requestsByTuple.computeIfAbsent(tuple, _ -> new ArrayList<>()).add(new Sending(now, String.valueOf(username)));
        if (preValidation) {
            var previous = lastPaced.get(side);
            judge(Rule.PACING, previous == null || now - previous >= TA_NANOS - SLACK_NANOS, () -> side
                    + " sent check " + transaction + " " + millis(now - previous) + " ms after its previous new check, "
                    + "less than Ta");
            lastPaced.put(side, now);
        } else {
            consentRequests.computeIfAbsent(List.of(side, tuple.local(), tuple.remote(), String.valueOf(username)),
                    _ -> new ArrayList<>()).add(now);
        }
        var model = roles.get(side);
        if (roleAttribute != null) {
            var applied = model.applied;
            if (applied != null && now > applied.since()) {
                judge(Rule.ROLE_APPLIED, roleAttribute.equals(applied.role()), () -> side + " sent check "
                        + transaction + " as " + roleAttribute + ", its first new check since the application set "
                        + "its role to " + applied.role() + " at " + millis(applied.since()) + " ms, with no role "
                        + "conflict between");
                model.applied = null;
            }
            var pending = model.pending;
            if (pending != null && pending.since < now) {
                judge(Rule.ROLE_SWITCH, roleAttribute.equals(pending.role) && (pending.oldTieBreaker == null
                        || !tieBreaker.equals(pending.oldTieBreaker)),
                        () -> side + " sent check " + transaction + " as " + roleAttribute + " with tie-breaker "
                                + tieBreaker + " after a 487 to its request as " + opposite(pending.role)
                                + " with tie-breaker " + pending.oldTieBreaker + " reached it"
                                + (pending.consent ? "; the 487 answered a request on a validated pair, a consent check"
                                : ""));
                model.pending = null;
            }
            if (pending == null || pending.since < now) {
                model.role = roleAttribute;
                model.tieBreaker = tieBreaker;
            }
        }
    }

    /// Judges the PRIORITY of a check by RFC 8445: its low 24 bits, local preference and component, are those of a
    /// local candidate whose checks leave from the check's source, and its type preference is the one value of the
    /// side's checks, none of the host, server-reflexive or relayed ones, and above the server-reflexive one.
    private void judgePriority(Side side, String transaction, Tuple tuple, long value, Set<Long> bases) {
        var typePreference = (int) (value >>> 24);
        var low = value & 0xFFFFFFL;
        var matches = bases.stream().anyMatch(priority -> (priority & 0xFFFFFFL) == low);
        var clash = typePreferences.get(side).entrySet().stream()
                .filter(entry -> entry.getValue().contains(typePreference)).map(Map.Entry::getKey).findFirst();
        var reflexive = typePreferences.get(side).getOrDefault("srflx", Set.of()).stream()
                .mapToInt(Integer::intValue).max();
        var belowReflexive = reflexive.isPresent() && typePreference <= reflexive.getAsInt();
        var first = checkTypePreference.putIfAbsent(side, typePreference);
        var constant = first == null || first == typePreference;
        judge(Rule.CHECK_PRIORITY, matches && clash.isEmpty() && !belowReflexive && constant, () -> side
                + " sent check " + transaction + " from " + tuple.local() + " with PRIORITY " + value
                + " (type preference " + typePreference + ")" + (matches ? "" : ", whose local preference and "
                + "component are those of no local candidate there (priorities " + bases + ")")
                + clash.map(type -> ", the type preference of its " + type + " candidates").orElse("")
                + (belowReflexive ? ", not above its server-reflexive type preference " + reflexive.getAsInt() : "")
                + (constant ? "" : ", not the type preference " + first + " of its first check"));
    }

    private void response(Side side, Tuple tuple, StunWire.Message message, boolean fingerprint, long now) {
        var check = checks.get(message.transaction());
        if (check == null || check.side == side) {
            return;
        }
        var success = message.messageClass() == StunWire.SUCCESS;
        var responder = roles.get(side);
        if (success && responder.applied != null && responder.applied.role().equals(check.roleAttribute)) {
            // a success to a peer claiming the role the application set is a conflict the responder resolved by
            // switching (RFC 8445 7.3.1.1), which ice.role-conflict judges
            responder.applied = null;
        }
        var code = success ? 0 : message.errorCode();
        if (success || code == 487) {
            var integrity = StunWire.integrityValid(message, check.key).orElse(false);
            var mapped = message.xorAddress(StunWire.XOR_MAPPED_ADDRESS);
            judge(Rule.RESPONSE_AUTH, fingerprint && integrity && (!success || mapped.isPresent()
                    && mapped.get().equals(tuple.remote())), () -> side + " answered check " + message.transaction()
                    + " with " + message + (fingerprint ? "" : ", no FINGERPRINT")
                    + (integrity ? "" : ", no MESSAGE-INTEGRITY that verifies under the request's key")
                    + (!success || mapped.isPresent() && mapped.get().equals(tuple.remote()) ? ""
                    : ", XOR-MAPPED-ADDRESS " + mapped.map(Object::toString).orElse("(none)") + " though it sends "
                    + "the response to " + tuple.remote()));
            var expected = check.tuple.remote();
            var nat = nats.get(side);
            var direct = tuple.local().getAddress().equals(server) || nat == null;
            judge(Rule.SYMMETRIC, direct ? tuple.local().equals(expected)
                    : expected.getAddress().equals(nat), () -> side + " answered check " + message.transaction()
                    + " from " + tuple.local() + ", but the check was sent to " + expected);
        }
        judgeRole(side, check, success, code, message);
    }

    private void judgeRole(Side side, Check check, boolean success, int code, StunWire.Message message) {
        var model = roles.get(side);
        if (check.roleAttribute == null || (!success && code != 487)) {
            return;
        }
        if (model.role == null || model.tieBreaker == null) {
            return;
        }
        var conflict = model.role.equals(check.roleAttribute);
        if (!conflict) {
            judge(Rule.ROLE_CONFLICT, success, () -> side + " answered 487 to check " + message.transaction()
                    + " as " + check.roleAttribute + " while its own checks claim " + model.role + ", no conflict");
            return;
        }
        var ownLarger = model.tieBreaker.compareTo(check.tieBreaker) >= 0;
        var retains = check.roleAttribute.equals("controlling") ? ownLarger : !ownLarger;
        var ownTieBreaker = model.tieBreaker;
        judge(Rule.ROLE_CONFLICT, retains != success, () -> side + " (" + model.role + ", tie-breaker "
                + ownTieBreaker + ") answered " + (success ? "success" : "487") + " to check "
                + message.transaction() + " as " + check.roleAttribute + " with tie-breaker " + check.tieBreaker
                + ": RFC 8445 7.3.1.1 requires " + (retains ? "487, keeping its role" : "switching its role"));
        if (success) {
            model.role = opposite(model.role);
            var pending = model.pending;
            if (pending != null && pending.since == now() && pending.role.equals(model.role)) {
                // the agent switched as a responder at the instant the 487 reached it; which it processed first
                // is not on the wire, and one that had already switched keeps its tie-breaker
                model.pending = new PendingSwitch(pending.role, null, pending.since, pending.consent);
            }
        }
    }

    /// Judges what only the end of the run can tell: the consent intervals, the retries a 438 asked for.
    ///
    /// @param endNanos the end of the run
    public synchronized void finish(long endNanos) {
        for (var pending : pendingRetries) {
            var closed = closedAt.get(pending.side);
            if (pending.deadline > endNanos || closed != null && closed < pending.deadline
                    || epochs.get(pending.side) != pending.epoch) {
                continue;
            }
            judge(Rule.TURN_438, false, () -> pending.side + " never retried " + StunWire.methodName(pending.method)
                    + " from " + pending.client + " with the nonce " + pending.nonce + " of the 438 that reached it");
        }
        pendingRetries.clear();
        for (var check : checks.values()) {
            if (check.preValidation || check.useCandidate || !consentRequest(check)) {
                continue;
            }
            judge(Rule.CONSENT_ONCE, check.transmissions.size() == 1, () -> check.side + " sent consent request "
                    + "on " + check.tuple + " " + check.transmissions.size() + " times, at "
                    + check.transmissions.stream().map(IceWireMonitor::millis).toList() + " ms");
        }
        judgeLostConsent(endNanos);
        if (!lossless) {
            return;
        }
        var judged = new ArrayList<Long>();
        for (var entry : consentRequests.entrySet()) {
            var key = entry.getKey();
            var tuple = new Tuple((Side) key.get(0), (InetSocketAddress) key.get(1), (InetSocketAddress) key.get(2));
            var times = data.get(tuple);
            if (times == null || lite.contains(tuple.side())) {
                continue;
            }
            var firstData = times.getFirst();
            var requests = entry.getValue();
            for (var i = 1; i < requests.size(); i++) {
                var start = requests.get(i - 1);
                var end = requests.get(i);
                if (start < firstData + SETTLE_AFTER_DATA_NANOS || disturbedNear(start, end)) {
                    continue;
                }
                var gap = end - start;
                var dataBetween = times.stream().anyMatch(time -> time > start + CONSENT_MAX_NANOS + SLACK_NANOS
                        && time < end);
                var tooShort = gap < CONSENT_MIN_NANOS - SLACK_NANOS;
                var tooLong = gap > CONSENT_MAX_NANOS + SLACK_NANOS && dataBetween;
                judge(Rule.CONSENT_INTERVAL, !tooShort && !tooLong, () -> tuple.side() + " sent consent requests "
                        + millis(gap) + " ms apart on " + tuple + " at " + millis(start) + " and " + millis(end)
                        + " ms" + (tooLong ? ", sending data meanwhile" : ""));
                if (!tooShort && gap <= CONSENT_MAX_NANOS + SLACK_NANOS) {
                    judged.add(gap);
                }
            }
        }
        consentIntervals.addAll(judged);
        if (judged.size() >= SPREAD_SAMPLE) {
            var shortest = judged.stream().mapToLong(Long::longValue).min().orElseThrow();
            var longest = judged.stream().mapToLong(Long::longValue).max().orElseThrow();
            judge(Rule.CONSENT_SPREAD, longest - shortest >= SPREAD_NANOS, () -> "the " + judged.size()
                    + " consent intervals judged span " + millis(longest - shortest) + " ms, from " + millis(shortest)
                    + " to " + millis(longest) + " ms, less than 0.8 s of the 4 to 6 s range");
        }
        if (judged.size() >= RANDOMIZED_SAMPLE) {
            var median = median(judged);
            var fixed = judged.stream().allMatch(gap -> Math.abs(gap - median) <= FIXED_SPREAD * median);
            judge(Rule.CONSENT_RANDOMIZED, !fixed, () -> "all " + judged.size() + " consent intervals judged lie "
                    + "within 2 % of their median of " + millis((long) median) + " ms: "
                    + judged.stream().map(IceWireMonitor::millis).toList());
        }
    }

    /// {@return whether a request on a validated pair is a consent check: the pair carried data before it, no 487 put
    /// the pair back to checking since, and no disturbance made the agent probe or renominate in the ten seconds
    /// before}
    private boolean consentRequest(Check check) {
        var first = check.transmissions.getFirst();
        var times = data.get(check.tuple);
        if (times == null || times.getFirst() >= first || disturbedNear(first, first)) {
            return false;
        }
        var conflict = conflicts.get(check.tuple);
        return conflict == null || conflict >= first;
    }

    /// Judges the requests sent on a 5-tuple after consent on it was lost while it carried data: none may reuse a
    /// username the tuple's requests carried before.
    private void judgeLostConsent(long endNanos) {
        for (var entry : credits.entrySet()) {
            var tuple = entry.getKey();
            var times = data.get(tuple);
            if (times == null || lite.contains(tuple.side())) {
                continue;
            }
            var received = entry.getValue();
            for (var i = 0; i < received.size(); i++) {
                var lostAt = received.get(i) + CONSENT_EXPIRY_NANOS;
                var next = i + 1 < received.size() ? received.get(i + 1) : Long.MAX_VALUE;
                if (next <= lostAt || lostAt > endNanos) {
                    continue;
                }
                // the pair was in use when consent expired: it carried data in the ten seconds before
                var inUse = times.stream().anyMatch(time -> time <= lostAt && time > lostAt - 10_000_000_000L);
                if (!inUse) {
                    continue;
                }
                var before = usernames.getOrDefault(tuple, Map.of());
                var reused = requestsByTuple.getOrDefault(tuple, List.of()).stream()
                        .filter(sending -> sending.nanos > lostAt && before.containsKey(sending.username)
                                && before.get(sending.username) <= lostAt)
                        .findFirst();
                judge(Rule.CONSENT_LOST, reused.isEmpty(), () -> tuple.side() + " checked " + tuple
                        + " with USERNAME " + reused.get().username + " at " + millis(reused.get().nanos)
                        + " ms, after consent on it expired at " + millis(lostAt) + " ms");
                break;
            }
        }
    }

    /// {@return the median of a non-empty list of durations}
    private static double median(List<Long> values) {
        var sorted = values.stream().sorted().toList();
        var middle = sorted.size() / 2;
        return sorted.size() % 2 == 1 ? sorted.get(middle) : (sorted.get(middle - 1) + sorted.get(middle)) / 2.0;
    }

    private boolean disturbedNear(long start, long end) {
        for (var time : disturbances) {
            if (time <= end && time > start - SETTLE_AFTER_DISTURBANCE_NANOS) {
                return true;
            }
        }
        return false;
    }

    private void judge(Rule rule, boolean holds, java.util.function.Supplier<String> problem) {
        var count = counts.get(rule);
        count[0]++;
        if (!holds) {
            count[1]++;
            violationsByRule.merge(rule, 1, Integer::sum);
            if (violations.size() < 50) {
                violations.add(rule.id() + ": at " + millis(now()) + " ms: " + problem.get() + " (" + rule.source()
                        + ")");
            }
        }
    }

    /// Fails with the first rule broken, naming it as the check.
    ///
    /// @throws TraceViolation if a rule was broken
    public synchronized void check() {
        if (violations.isEmpty()) {
            return;
        }
        var first = violations.getFirst();
        var id = first.substring(0, first.indexOf(':'));
        var message = first.substring(first.indexOf(':') + 2);
        throw new TraceViolation(id, message);
    }

    /// {@return the rules broken, by id, with how many times each was}
    public synchronized Map<String, Integer> broken() {
        var broken = new TreeMap<String, Integer>();
        violationsByRule.forEach((rule, count) -> broken.put(rule.id(), count));
        return broken;
    }

    /// {@return how many times each rule judged something and was broken, by rule}
    public synchronized Map<Rule, long[]> counts() {
        var copy = new LinkedHashMap<Rule, long[]>();
        counts.forEach((rule, count) -> copy.put(rule, count.clone()));
        return copy;
    }

    /// {@return every violation recorded, at most 50}
    public synchronized List<String> violations() {
        return List.copyOf(violations);
    }

    /// {@return the consent intervals judged, in nanoseconds}
    public synchronized List<Long> consentIntervals() {
        return List.copyOf(consentIntervals);
    }

    /// {@return the copies of application datagrams the network delivered toward a side, by content, with the virtual
    /// time of each copy: what the side's agent may hand its receiver, once per copy at most}
    ///
    /// A copy counts when the trace's links route it to an address of the side, before a NAT or a closed socket may
    /// refuse it; one relayed by the TURN server counts as the datagram its Data indication or ChannelData carries.
    ///
    /// @param side the receiving side
    public synchronized Map<ByteBuffer, List<Long>> dataDelivered(Side side) {
        var copy = new HashMap<ByteBuffer, List<Long>>();
        dataDelivered.get(side).forEach((content, times) -> copy.put(content, List.copyOf(times)));
        return copy;
    }

    /// {@return the datagrams from addresses on no side and not the server's}
    public synchronized long unattributed() {
        return unattributed;
    }

    /// {@return the rules as a table: id, source, judged, broken}
    public static String table(Map<Rule, long[]> counts) {
        var text = new StringBuilder("rule\tsource\tjudged\tbroken\n");
        new TreeMap<>(counts).forEach((rule, count) -> text.append(rule.id()).append('\t').append(rule.source())
                .append('\t').append(count[0]).append('\t').append(count[1]).append('\n'));
        return text.toString();
    }

    private static String opposite(String role) {
        return role.equals("controlling") ? "controlled" : "controlling";
    }

    static long millis(long nanos) {
        return nanos / 1_000_000;
    }

    /// A logical 5-tuple of a side: its local address (an agent socket, or the relayed address of its allocation)
    /// and the remote one.
    record Tuple(Side side, InetSocketAddress local, InetSocketAddress remote) {
        @Override
        public String toString() {
            return local + " -> " + remote;
        }
    }

    /// One connectivity or consent check.
    private static final class Check {
        private final Side side;
        private final Tuple tuple;
        private final String username;
        private final byte[] key;
        private final boolean preValidation;
        private final boolean useCandidate;
        private final String roleAttribute;
        private final String tieBreaker;
        private final List<Long> transmissions = new ArrayList<>();

        Check(Side side, Tuple tuple, String username, byte[] key, boolean preValidation, boolean useCandidate,
              String roleAttribute, String tieBreaker, long first) {
            this.side = side;
            this.tuple = tuple;
            this.username = username;
            this.key = key;
            this.preValidation = preValidation;
            this.useCandidate = useCandidate;
            this.roleAttribute = roleAttribute;
            this.tieBreaker = tieBreaker;
            transmissions.add(first);
        }
    }

    /// The role a side's agent holds, as its checks and the 487s it received tell it.
    private static final class RoleModel {
        private String role;
        private String tieBreaker;
        private PendingSwitch pending;
        /// The role the application set, until the first new check after it or a role conflict.
        private Applied applied;
    }

    /// A role the application set, and when.
    private record Applied(String role, long since) {
    }

    /// A check as the wire shows it to anyone on the path.
    ///
    /// @param username   its USERNAME, `RFRAG:LFRAG`
    /// @param target     where it was sent, an address of the other side
    /// @param role       `controlling` or `controlled`, as its role attribute claims
    /// @param tieBreaker its tie-breaker, as hex
    public record ObservedCheck(String username, InetSocketAddress target, String role, String tieBreaker) {
    }

    /// A role switch a delivered 487 asked for.
    private record PendingSwitch(String role, String oldTieBreaker, long since, boolean consent) {
    }

    /// One request to the TURN server.
    private record TurnRequest(Side side, InetSocketAddress local, StunWire.Message message, long first,
                               String username, String realm, String nonce, boolean authenticated, int epoch) {
        String transaction() {
            return message.transaction();
        }
    }

    /// One new request on a tuple.
    private record Sending(long nanos, String username) {
    }

    /// A 401 to an authenticated request.
    private record Unauthenticated(String username, String realm, int epoch, long at) {
    }

    /// A 438 waiting for its retry.
    private record PendingRetry(Side side, InetSocketAddress client, String nonce, int method, long deadline,
                                int epoch) {
    }

    /// One allocation, as the server's answers describe it.
    private static final class Allocation {
        private final Side side;
        private final InetSocketAddress client;
        private final InetSocketAddress relayed;
        private long expires;
        private boolean deleted;
        private boolean deleteSent;
        private boolean restarted;
        private final Map<InetAddress, Permission> permissions = new HashMap<>();
        private final Map<Integer, Channel> channels = new HashMap<>();

        Allocation(Side side, InetSocketAddress client, InetSocketAddress relayed, long expires) {
            this.side = side;
            this.client = client;
            this.relayed = relayed;
            this.expires = expires;
        }
    }

    /// One permission: when the server granted it and whether its success reached the client.
    private static final class Permission {
        private final long grantedAt;
        private final String transaction;
        private boolean delivered;

        Permission(long grantedAt, String transaction, boolean delivered) {
            this.grantedAt = grantedAt;
            this.transaction = transaction;
            this.delivered = delivered;
        }
    }

    /// One channel binding.
    private static final class Channel {
        private final InetSocketAddress peer;
        private final long boundAt;
        private final String transaction;
        private boolean delivered;

        Channel(InetSocketAddress peer, long boundAt, String transaction, boolean delivered) {
            this.peer = peer;
            this.boundAt = boundAt;
            this.transaction = transaction;
            this.delivered = delivered;
        }
    }

    /// {@return the side a transport address belongs to, from a map of addresses}
    static Optional<Side> sideOf(Map<InetAddress, Side> map, InetSocketAddress address) {
        return Optional.ofNullable(map.get(address.getAddress()));
    }
}
