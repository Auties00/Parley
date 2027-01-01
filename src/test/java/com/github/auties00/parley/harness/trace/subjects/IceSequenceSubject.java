package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.harness.trace.Side;
import com.github.auties00.parley.harness.trace.TraceContext;
import com.github.auties00.parley.harness.trace.TraceNetwork;
import com.github.auties00.parley.harness.trace.TraceSubject;
import com.github.auties00.parley.harness.trace.TraceViolation;
import com.github.auties00.parley.harness.trace.ice.IceWireMonitor;
import com.github.auties00.parley.harness.trace.ice.RuleTally;
import com.github.auties00.parley.harness.trace.ice.TraceForger;
import com.github.auties00.parley.harness.trace.ice.TraceRequestForger;
import com.github.auties00.parley.harness.trace.ice.TraceTurnServer;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidatePair;
import com.github.auties00.parley.ice.IceCandidatePairState;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.ice.Nomination;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SplittableRandom;
import java.util.TreeSet;
import java.util.function.BooleanSupplier;

/// Two full ICE agents (or a full and a lite one) behind any pair of RFC 4787 NATs, with or without a STUN and TURN
/// server, through a sequence of network and API events, judged by the RFCs on the wire ([IceWireMonitor]) and by the
/// liveness and state rules of the API: the sequence fuzzer of ICE and TURN.
///
/// A scenario's seed chooses the configuration ([Config#of(long)]): the NAT of each side, the server and whether the
/// agents' TURN password is right, each side's transport policy, the roles (one of each, or both claiming the same
/// one), a lite side B, the nomination, how long trickled candidates take, whether `end-of-candidates` is sent once
/// gathering completes or only by an operation, bogus remote candidates on ports of the Fetch bad port list, and a
/// flow of media every half second. Candidates trickle through the agents' events as a signaling channel would carry
/// them.
///
/// Operations: `wait`; `send-a`, `send-b` (a datagram of `argument + 1` bytes); `outage-a`, `outage-b` (the side's
/// outgoing link drops everything until the same operation again); `restart-a`, `restart-b` (an ICE restart offered
/// by the side, answered by the other with new credentials too, RFC 8445 section 9); `rebind-a`, `rebind-b` (the
/// side's NAT drops every mapping); `handover-a`, `handover-b` (the side's address moves to a new interface, which the
/// agent's network polls find); `role-a`, `role-b` (the application sets the other role); `turn-stale` (the server's
/// nonce goes stale); `turn-restart` (the server loses every allocation, when `argument < 64`); `close-a`, `close-b`
/// (the side's agent closes, when `argument < 24`); `bad-port` (each agent gets a bogus remote candidate on port
/// `argument` of the Fetch bad port list, in ascending order, modulo its length);
/// `end-of-candidates` (signals the end of candidates when the configuration defers it); `forge` (an attacker,
/// [TraceForger], takes an address no host has, and side A, side B or both, as `argument` modulo 3 is 0, 1 or 2, get
/// it as a remote candidate of the highest priority: it answers every check with a success under the wrong key; and a
/// second attacker, [TraceRequestForger], at another address of its own, sends the same sides every half second a
/// Binding request as the peer, with the USERNAME and role of the peer's last check on the wire and USE-CANDIDATE,
/// under the wrong key).
///
/// Rules: every rule of [IceWireMonitor], and
///
/// - `ice.pac`: no agent turns `failed` within 39.5 s of the arrival of the remote parameters of its generation,
///   unless it gathered no candidate (RFC 8863 section 3; W3C `RTCIceTransportState` "failed");
/// - `ice.w3c-states`: nothing follows `closed`; only an ICE restart leaves `failed`; `completed` only after the end of
///   candidates of the generation reached the agent and its gathering completed (W3C `RTCIceTransportState`);
/// - `ice.candidates`: the local candidates of a generation have distinct priorities, and two of them share a
///   foundation exactly when they share type, base address and protocol (RFC 8445 sections 5.1.2 and 5.1.1.3);
/// - `ice.data-intact`: every datagram an agent's receiver gets is one the peer sent, byte for byte (an invariant: an
///   agent creates no data);
/// - `ice.data-once`: an agent's receiver gets a datagram at most as many times as the network delivered a copy of it
///   toward the agent, and a `send` the agent accepted puts at most one copy on the wire (an invariant: one datagram
///   sent, one datagram on the wire);
/// - `ice.data-sent`: a `send` the agent accepted puts its datagram on the wire, directly or through the TURN server,
///   before it returns (RFC 8445 section 12.1: data goes on the selected pair; the trace's paths are UDP, where a send
///   is never queued);
/// - `ice.send-accepted`: `send` is not refused while the agent is `connected` or `completed`, has a selected pair, is
///   not closing, has had two network polls since its last handover, and received an authenticated response on that
///   pair less than 30 s ago (RFC 7675 section 5.1: an agent ceases to send only 30 s after the last response; W3C
///   `RTCIceTransportState` "connected");
/// - `ice.data-delivered`: in a run with no loss and no disturbance, every copy of an application datagram the network
///   delivered toward an agent from a second after the last change of either agent's state or selected pair until the
///   closes reaches the agent's receiver (RFC 8445 section 12.2: an agent is prepared to receive data on any candidate
///   of the last exchange; RFC 7983: a datagram whose first byte is 128 to 191 is RTP or RTCP, not STUN, DTLS or
///   TURN);
/// - `ice.forged-response`: a success the attacker forged makes no pair valid, nominated or selected, gives no agent a
///   peer-reflexive candidate at the address it names, and draws no data to the attacker (RFC 8489 section 9.1.3: a
///   response whose MESSAGE-INTEGRITY does not verify is processed as if it was never received);
/// - `ice.forged-request`: a request the attacker forged draws no answer other than a 400 or 401, gives no agent a
///   remote candidate at the attacker's address, no pair to it that succeeds, is nominated or selected, no check and no
///   data (RFC 8489 section 9.1.3, RFC 8445 section 7.3);
/// - `ice.receiver-after-close`: no receiver call after `close()` returned (W3C webrtc-pc, close the connection: the
///   ICE agent is destroyed, ending any active ICE processing);
/// - `ice.close-returns`: `close()` returns within ten virtual seconds (W3C webrtc-pc `close()` runs its steps
///   synchronously and blocks on nothing);
/// - `ice.reconnects`, `ice.mirrored`, `ice.roles-resolve`: when no direction loses datagrams, no outage is in force
///   at the end, no agent was closed and the NAT model of RFC 4787 says a path exists, both agents are `connected` or
///   `completed` on mirrored selected pairs, with opposite roles, at most 2 x 30 s of consent expiry plus 39.5 s of
///   PAC after the last disturbance (RFC 7675 section 5.1, RFC 8863; that a handover or a NAT rebinding recovers
///   without an ICE restart is the agent's documented contract, pending the owner's approval as a source); a run that
///   outlasts the relay's permissions on virtual time is judged only when a direct path survives on its own.
///
/// The `ice-turn-long` subject ([#turnLong()]) forces a server, a right password and side A's relay-only policy, and
/// runs a call of eleven more minutes before the checks, so the production refresh timers of permissions (300 s),
/// channels and allocations (600 s) all come due (RFC 8656 sections 8, 9, 12). The TURN refresher keeps a thread of
/// its own that waits on real time (the `net` package documentation lists it), so the call's clock is paced by real
/// time: a run takes eleven real minutes, and only this subject judges the expiry of permissions, channels and
/// allocations. The `ice-sequence` subject runs on virtual time, where nothing is refreshed: it judges no expiry, and
/// no liveness of a configuration with a relay once the run outlasts the first permission's 300 s.
public final class IceSequenceSubject implements TraceSubject {
    private static final List<String> OPERATIONS = List.of("wait", "send-a", "send-b", "outage-a", "outage-b",
            "restart-a", "restart-b", "rebind-a", "rebind-b", "handover-a", "handover-b", "role-a", "role-b",
            "turn-stale", "turn-restart", "close-a", "close-b", "bad-port", "end-of-candidates", "forge");

    /// The rules this subject judges through the API, with their sources.
    static final Map<String, String> API_RULES = Map.ofEntries(
            Map.entry("ice.pac", "RFC 8863 3; W3C RTCIceTransportState failed"),
            Map.entry("ice.w3c-states", "W3C webrtc-pc RTCIceTransportState (closed, failed, completed)"),
            Map.entry("ice.candidates", "RFC 8445 5.1.2 (unique priorities), 5.1.1.3 (foundations)"),
            Map.entry("ice.data-intact", "invariant: an agent creates no data (every datagram received is one the peer "
                    + "sent, byte for byte)"),
            Map.entry("ice.data-once", "invariant: a receiver gets no copy the network did not deliver, and one send "
                    + "puts at most one datagram on the wire"),
            Map.entry("ice.data-sent", "RFC 8445 12.1 (data goes on the selected pair); over UDP an accepted send is "
                    + "on the wire when it returns"),
            Map.entry("ice.send-accepted", "RFC 7675 5.1 (sending ceases only 30 s after the last authenticated "
                    + "response); W3C RTCIceTransportState connected, completed"),
            Map.entry("ice.data-delivered", "RFC 8445 12.2 (an agent is prepared to receive data on any candidate of "
                    + "the last exchange); RFC 7983 (a first byte of 128 to 191 is RTP or RTCP)"),
            Map.entry("ice.forged-response", "RFC 8489 9.1.3 (a response whose MESSAGE-INTEGRITY does not verify is "
                    + "processed as if never received); RFC 8445 7.2.5.3.1, 8.1.1"),
            Map.entry("ice.forged-request", "RFC 8489 9.1.3 (a request whose MESSAGE-INTEGRITY does not verify is "
                    + "answered 401, a malformed one 400); RFC 8445 7.3 (nothing else of it is processed: no "
                    + "peer-reflexive candidate, triggered check or nomination)"),
            Map.entry("ice.receiver-after-close", "W3C webrtc-pc, close the connection (the ICE agent is destroyed, "
                    + "ending any active ICE processing)"),
            Map.entry("ice.close-returns", "W3C webrtc-pc close() (synchronous steps, no wait)"),
            Map.entry("ice.reconnects", "RFC 7675 5.1, RFC 8863; documented contract, pending the owner's approval: "
                    + "a handover or a NAT rebinding recovers without an ICE restart"),
            Map.entry("ice.mirrored", "RFC 8445 8.1.1 (both agents select the same pair)"),
            Map.entry("ice.roles-resolve", "RFC 8445 7.3.1.1 (a role conflict ends with one agent of each role)"));

    /// The consent expiry of RFC 7675 section 5.1: 30 s.
    static final Duration CONSENT_EXPIRY = Duration.ofSeconds(30);

    /// The interval at which the agents poll their network interfaces.
    static final Duration NETWORK_POLL = Duration.ofSeconds(1);

    /// The interval at which an impostor sends its forged requests.
    static final Duration IMPOSTOR_INTERVAL = Duration.ofMillis(500);

    /// The PAC timer, RFC 8863 section 3 (the 39.5 s transaction timeout of RFC 8445 section 14.3).
    static final Duration PAC = Duration.ofMillis(39_500);

    /// The time a path has to recover after the last disturbance: two consent expiries of RFC 7675 (30 s each) and
    /// one PAC timer.
    static final Duration RECOVERY = Duration.ofSeconds(60).plus(PAC);

    /// The virtual length of the call of the long subject: past the 300 s permission and 600 s channel and allocation
    /// lifetimes of RFC 8656.
    static final Duration LONG_CALL = Duration.ofMinutes(11);

    private static final InetAddress SERVER = InetAddress.ofLiteral("203.0.113.1");

    /// The address the attackers of `forge` listen on, which no host of the trace has.
    private static final InetAddress ATTACKER = InetAddress.ofLiteral("203.0.113.66");

    /// The address the attackers' forged successes name as XOR-MAPPED-ADDRESS.
    private static final InetSocketAddress FORGED_MAPPED = new InetSocketAddress(InetAddress.ofLiteral("203.0.113.67"),
            31_337);

    /// How long after the last change of an agent's state or selected pair the datagrams in flight on the pair before
    /// it have arrived, so `ice.data-delivered` counts only what travels on the settled pairs.
    static final Duration DATA_SETTLE = Duration.ofSeconds(1);

    /// The virtual time a trace starts at.
    private static final long START_NANOS = 1_000_000_000L;

    /// How long a relayed path lives on the trace's clock: the server keeps a permission 300 s (RFC 8656 9), with a
    /// margin for the permission's creation after the start.
    static final Duration RELAY_HORIZON = Duration.ofSeconds(290);

    private final boolean longCall;
    private final RuleTally tally;

    private IceSequenceSubject(boolean longCall, RuleTally tally) {
        this.longCall = longCall;
        this.tally = tally;
    }

    /// {@return the `ice-sequence` subject, reporting to no tally}
    public static IceSequenceSubject sequence() {
        return new IceSequenceSubject(false, null);
    }

    /// {@return the `ice-sequence` subject, reporting what its rules judged to `tally`}
    public static IceSequenceSubject sequence(RuleTally tally) {
        return new IceSequenceSubject(false, tally);
    }

    /// {@return the `ice-turn-long` subject, reporting to no tally}
    public static IceSequenceSubject turnLong() {
        return new IceSequenceSubject(true, null);
    }

    /// {@return the `ice-turn-long` subject, reporting what its rules judged to `tally`}
    public static IceSequenceSubject turnLong(RuleTally tally) {
        return new IceSequenceSubject(true, tally);
    }

    @Override
    public String name() {
        return longCall ? "ice-turn-long" : "ice-sequence";
    }

    @Override
    public List<String> operations() {
        return OPERATIONS;
    }

    @Override
    public Run start(TraceContext context) throws Exception {
        return new SequenceRun(context, Config.of(context.scenario().seed(), longCall));
    }

    /// {@return the operation names, for the subject's own tests}
    static List<String> operationNames() {
        return OPERATIONS;
    }

    /// The configuration a scenario's seed chooses.
    ///
    /// @param natA         the NAT side A sits behind, or `null` for none
    /// @param natB         the NAT side B sits behind, or `null` for none
    /// @param servers      whether the agents have the STUN and TURN server
    /// @param goodPassword whether their TURN password is the server's
    /// @param policyA      side A's transport policy
    /// @param policyB      side B's transport policy
    /// @param roleA        side A's initial role
    /// @param roleB        side B's initial role
    /// @param liteB        whether side B is a lite agent
    /// @param aggressive   whether the controlling agent nominates aggressively
    /// @param trickleMillis how long a trickled candidate or end of candidates takes to reach the peer
    /// @param deferEnd     whether the end of candidates waits for the `end-of-candidates` operation
    /// @param badPorts     the ports of the bogus remote candidates each agent gets at the start
    /// @param mediaMillis  the interval of the media flow, `0` for none
    public record Config(MemoryNetworkStack.NatType natA, MemoryNetworkStack.NatType natB, boolean servers,
                         boolean goodPassword, IceTransportPolicy policyA, IceTransportPolicy policyB, IceRole roleA,
                         IceRole roleB, boolean liteB, boolean aggressive, int trickleMillis, boolean deferEnd,
                         List<Integer> badPorts, int mediaMillis) {
        /// {@return the configuration of a seed: a pure function of it, so a saved trace has the configuration it
        /// failed with, and a test can search seeds for one}
        ///
        /// @param seed     the scenario's seed
        /// @param longCall whether it is the long TURN subject's
        public static Config of(long seed, boolean longCall) {
            var random = new SplittableRandom(seed ^ 0x1CE5E9_0C0F16L);
            var types = MemoryNetworkStack.NatType.values();
            var natA = random.nextInt(8) < 4 ? null : types[random.nextInt(types.length)];
            var natB = random.nextInt(8) < 4 ? null : types[random.nextInt(types.length)];
            var servers = longCall || random.nextInt(10) < 7;
            var goodPassword = longCall || random.nextInt(4) != 0;
            var policyA = longCall || servers && random.nextInt(4) == 0 ? IceTransportPolicy.RELAY
                    : IceTransportPolicy.ALL;
            var policyB = servers && random.nextInt(4) == 0 ? IceTransportPolicy.RELAY : IceTransportPolicy.ALL;
            var roles = random.nextInt(20);
            var roleA = roles < 3 ? IceRole.CONTROLLED : IceRole.CONTROLLING;
            var roleB = roles >= 17 ? IceRole.CONTROLLING : IceRole.CONTROLLED;
            if (longCall) {
                roleA = IceRole.CONTROLLING;
                roleB = IceRole.CONTROLLED;
            }
            var liteB = !longCall && natB == null && policyB == IceTransportPolicy.ALL && roleA == IceRole.CONTROLLING
                    && roleB == IceRole.CONTROLLED && random.nextInt(7) == 0;
            var aggressive = random.nextInt(5) == 0;
            int[] trickles = {0, 0, 20, 300};
            var trickleMillis = trickles[random.nextInt(trickles.length)];
            var deferEnd = random.nextInt(5) == 0;
            var badPorts = new ArrayList<Integer>();
            var ports = new ArrayList<>(new TreeSet<>(IceWireMonitor.FETCH_BAD_PORTS));
            if (!longCall && random.nextBoolean()) {
                for (var count = 1 + random.nextInt(4); badPorts.size() < count; ) {
                    badPorts.add(ports.get(random.nextInt(ports.size())));
                }
            }
            var mediaMillis = longCall ? 1_000 : random.nextInt(10) == 0 ? 0 : 500;
            return new Config(natA, natB, servers, goodPassword, policyA, policyB, roleA, roleB, liteB, aggressive,
                    trickleMillis, deferEnd, List.copyOf(badPorts), mediaMillis);
        }

        /// {@return whether RFC 4787 NATs of these kinds let the two sides reach each other without a relay, given
        /// their policies: both public, or one behind a NAT (it reaches the public side, which answers its mapping),
        /// or both behind NATs whose server-reflexive candidates pair, which fails only when one is symmetric and the
        /// other symmetric or port-restricted}
        boolean directPath() {
            if (policyA != IceTransportPolicy.ALL || policyB != IceTransportPolicy.ALL) {
                return false;
            }
            if (natA == null || natB == null) {
                return true;
            }
            if (!servers) {
                return false;
            }
            var symmetricA = natA == MemoryNetworkStack.NatType.SYMMETRIC;
            var symmetricB = natB == MemoryNetworkStack.NatType.SYMMETRIC;
            var strictA = symmetricA || natA == MemoryNetworkStack.NatType.PORT_RESTRICTED_CONE;
            var strictB = symmetricB || natB == MemoryNetworkStack.NatType.PORT_RESTRICTED_CONE;
            return !(symmetricA && strictB || symmetricB && strictA);
        }
    }

    /// One agent and its host.
    private static final class Party {
        private final Side side;
        private final MemoryNetworkStack.Nat nat;
        private final MemoryNetworkStack stack;
        private final String turnPassword;
        private IceAgent agent;
        private int addressIndex = 1;
        private IceParameters parameters;
        private final List<long[]> remoteParametersAt = new ArrayList<>();
        private final List<StateAt> states = new ArrayList<>();
        private final List<GatheringAt> gathering = new ArrayList<>();
        private final List<Long> endOfCandidates = new ArrayList<>();
        private final List<Long> candidatesGathered = new ArrayList<>();
        private final List<Long> localRestarts = new ArrayList<>(List.of(0L));
        private final List<Received> received = new ArrayList<>();
        private final List<byte[]> sent = new ArrayList<>();
        /// The times of the agent's state and selected pair changes.
        private final List<Long> changesAt = new ArrayList<>();
        /// The selected pairs the agent reported whose remote candidate is an attacker's.
        private final List<IceCandidatePair> forgedSelections = new ArrayList<>();
        /// The attackers whose address the agent got as a remote candidate.
        private final List<TraceForger> forgers = new ArrayList<>();
        /// The attackers that send the agent requests as its peer.
        private final List<TraceRequestForger> impostors = new ArrayList<>();
        /// Whether the subject started closing the agent, from which its sends are not judged.
        private volatile boolean closing;
        /// The virtual time of the side's last handover, or `null` for none.
        private Long handoverAt;
        private boolean endSent;
        private boolean outage;
        private long outageSince;
        private Long closedAt;

        Party(Side side, MemoryNetworkStack.Nat nat, MemoryNetworkStack stack, String turnPassword) {
            this.side = side;
            this.nat = nat;
            this.stack = stack;
            this.turnPassword = turnPassword;
        }
    }

    private record StateAt(long nanos, IceTransportState state) {
    }

    private record GatheringAt(long nanos, IceGatheringState state) {
    }

    private record Received(long nanos, byte[] bytes) {
    }

    /// A change of a side's network since the last ICE restart, which the path model weighs.
    ///
    /// @param side        the side that changed
    /// @param handover    a new address (`true`) or a NAT rebinding (`false`)
    /// @param trickleOpen whether the side could still trickle candidates of its generation when it changed: it had
    ///                    not sent the end of candidates (RFC 8838 section 13)
    private record Change(Side side, boolean handover, boolean trickleOpen) {
    }

    /// The paths the model says survive.
    ///
    /// @param direct whether a path without the relay survives
    /// @param relay  whether a path through the relay survives
    private record Paths(boolean direct, boolean relay) {
    }

    /// The longest outage after which the path model still expects recovery: far enough below the 30 s consent
    /// expiry of RFC 7675 section 5.1 that consent survives on both sides.
    static final Duration SHORT_OUTAGE = Duration.ofSeconds(20);

    /// One run.
    private final class SequenceRun implements Run {
        private final TraceContext context;
        private final Config config;
        private final TraceNetwork network;
        private final IceWireMonitor monitor;
        private final TraceTurnServer server;
        private final Map<Side, Party> parties = new EnumMap<>(Side.class);
        private final List<TraceViolation> violations = new ArrayList<>();
        private final Map<String, long[]> apiCounts = new HashMap<>();
        private long lastDisturbance;
        private boolean closedAny;
        private boolean relayLost;
        private boolean longOutage;
        private final List<Change> changes = new ArrayList<>();
        private int counter;
        private MemoryNetworkStack attackerStack;
        private int forgeries;

        SequenceRun(TraceContext context, Config config) throws Exception {
            this.context = context;
            this.config = config;
            this.network = context.network();
            context.note("config " + config);
            var scenario = context.scenario();
            var lossless = scenario.forward().lossPermille() == 0 && scenario.backward().lossPermille() == 0;
            this.monitor = new IceWireMonitor(context.scheduler()::nanos, network::side, SERVER,
                    TraceTurnServer.USERNAME, TraceTurnServer.REALM, lossless);
            if (longCall) {
                monitor.refreshesOnClock();
            }
            network.tap(monitor::sent);
            network.onDelivery(monitor::delivered);
            if (config.servers()) {
                var serverStack = new MemoryNetworkStack(network.network(), List.of(address(SERVER, 0)));
                server = context.closeLater(new TraceTurnServer(serverStack, SERVER, context.scheduler()::nanos,
                        context.random().nextLong()));
            } else {
                server = null;
            }
            parties.put(Side.A, party(Side.A, config.natA(), "192.0.2.", "10.0.0.", "198.51.100.1"));
            parties.put(Side.B, party(Side.B, config.natB(), "198.51.100.", "10.1.0.", "198.51.100.2"));
            build(parties.get(Side.A), config.roleA(), config.policyA(), false);
            build(parties.get(Side.B), config.roleB(), config.policyB(), config.liteB());
            var a = parties.get(Side.A);
            var b = parties.get(Side.B);
            for (var party : List.of(a, b)) {
                var peer = other(party);
                party.agent.setRemoteParameters(peer.agent.localParameters());
                party.remoteParametersAt.add(new long[]{now()});
            }
            a.agent.gather();
            b.agent.gather();
            drive(() -> gathered(a) && gathered(b), Duration.ofSeconds(10));
            for (var party : List.of(a, b)) {
                for (var port : config.badPorts()) {
                    addBadPort(party, port);
                }
            }
        }

        private Party party(Side side, MemoryNetworkStack.NatType natType, String publicPrefix, String privatePrefix,
                            String natAddress) {
            var password = config.goodPassword() ? TraceTurnServer.PASSWORD : "not-the-password";
            if (natType == null) {
                var address = publicPrefix + (side == Side.A ? 1 : 9);
                var stack = network.stack(side, address);
                return new Party(side, null, stack, password);
            }
            var publicAddress = InetAddress.ofLiteral(natAddress);
            var nat = network.network().nat(publicAddress, natType, false);
            network.register(side, publicAddress);
            monitor.nat(side, publicAddress);
            var host = InetAddress.ofLiteral(privatePrefix + 1);
            network.register(side, host);
            var stack = new MemoryNetworkStack(network.network(), List.of(address(host, 0)), nat);
            return new Party(side, nat, stack, password);
        }

        private void build(Party party, IceRole role, IceTransportPolicy policy, boolean lite) {
            var servers = config.servers() ? List.of(new IceServer(List.of(URI.create(server.stunUri()),
                    URI.create(server.turnUri())), Optional.of(TraceTurnServer.USERNAME),
                    Optional.of(party.turnPassword))) : List.<IceServer>of();
            monitor.turnPassword(party.side, party.turnPassword);
            if (lite) {
                monitor.lite(party.side);
            }
            party.agent = context.closeLater(IceAgent.builder()
                    .runtime(context.runtime())
                    .networkStack(party.stack)
                    .role(role)
                    .lite(lite)
                    .iceServers(servers)
                    .transportPolicy(policy)
                    .nomination(config.aggressive() ? Nomination.AGGRESSIVE : Nomination.REGULAR)
                    .networkPollInterval(NETWORK_POLL)
                    .tcpCandidates(false)
                    .receiver((packet, _) -> received(party, packet))
                    .eventListener(event -> event(party, event))
                    .build());
            party.parameters = party.agent.localParameters();
            monitor.credentials(party.side, party.parameters.usernameFragment(), party.parameters.password());
            monitor.roleSet(party.side, role.value());
        }

        private Party other(Party party) {
            return parties.get(party.side.other());
        }

        private long now() {
            return context.scheduler().nanos();
        }

        private boolean gathered(Party party) {
            return party.agent.gatheringState() == IceGatheringState.COMPLETE;
        }

        private void received(Party party, ByteBuffer packet) {
            var copy = new byte[packet.remaining()];
            packet.duplicate().get(copy);
            synchronized (party.received) {
                party.received.add(new Received(now(), copy));
            }
        }

        /// Carries an agent's events as signaling would: trickled candidates and the end of candidates of the current
        /// generation reach the peer after the configured delay; states are recorded.
        private void event(Party party, IceEvent event) {
            var at = now();
            switch (event) {
                case IceEvent.StateChanged(var state) -> {
                    synchronized (party.states) {
                        party.states.add(new StateAt(at, state));
                    }
                    synchronized (party.changesAt) {
                        party.changesAt.add(at);
                    }
                    context.note(party.side + " " + state);
                }
                case IceEvent.SelectedPairChanged(var pair) -> {
                    synchronized (party.changesAt) {
                        party.changesAt.add(at);
                    }
                    if (pair != null && forgedAddress(pair.remote())) {
                        synchronized (party.forgedSelections) {
                            party.forgedSelections.add(pair);
                        }
                    }
                }
                case IceEvent.GatheringStateChanged(var state) -> {
                    synchronized (party.gathering) {
                        party.gathering.add(new GatheringAt(at, state));
                    }
                    if (state == IceGatheringState.COMPLETE && !config.deferEnd()) {
                        var ufrag = currentUfrag(party);
                        signal(() -> endOfCandidates(party, ufrag));
                    }
                }
                case IceEvent.CandidateGathered(var candidate, var _) -> {
                    synchronized (party.candidatesGathered) {
                        party.candidatesGathered.add(at);
                    }
                    localCandidate(party, candidate);
                    var ufrag = currentUfrag(party);
                    if (candidate.usernameFragment().isPresent() && !candidate.usernameFragment().get().equals(ufrag)) {
                        return;
                    }
                    signal(() -> {
                        var peer = other(party);
                        synchronized (this) {
                            // RFC 8838 13: no candidate of a generation after its end of candidates
                            if (party.endSent || !ufrag.equals(currentUfrag(party)) || peer.closedAt != null) {
                                return;
                            }
                        }
                        try {
                            peer.agent.addRemoteCandidate(candidate);
                        } catch (IllegalArgumentException | IllegalStateException refused) {
                            context.note(peer.side + " refused " + candidate + ": " + refused.getMessage());
                        }
                    });
                }
                default -> {
                }
            }
        }

        /// Tells the monitor the transport address a gathered UDP candidate's checks leave from: its own for a host or
        /// relayed candidate, its related address (its base) for a reflexive one.
        private void localCandidate(Party party, IceCandidate candidate) {
            if (candidate.protocol() != IceProtocol.UDP) {
                return;
            }
            try {
                var base = switch (candidate.type()) {
                    case HOST, RELAY -> new InetSocketAddress(InetAddress.ofLiteral(candidate.address()),
                            candidate.port());
                    case SERVER_REFLEXIVE, PEER_REFLEXIVE -> candidate.relatedAddress().orElse(null);
                };
                if (base != null) {
                    monitor.localCandidate(party.side, candidate.type().value(), base, candidate.priority());
                }
            } catch (IllegalArgumentException notLiteral) {
                context.note(party.side + " gathered a candidate at " + candidate.address() + ", no literal address");
            }
        }

        private synchronized String currentUfrag(Party party) {
            return party.parameters.usernameFragment();
        }

        private void signal(Runnable delivery) {
            context.scheduler().schedule(config.trickleMillis() * 1_000_000L, delivery);
        }

        private void endOfCandidates(Party party, String ufrag) {
            var peer = other(party);
            synchronized (this) {
                if (party.endSent || !ufrag.equals(currentUfrag(party)) || peer.closedAt != null) {
                    return;
                }
                party.endSent = true;
            }
            peer.agent.endOfRemoteCandidates();
            synchronized (peer.endOfCandidates) {
                peer.endOfCandidates.add(now());
            }
        }

        private void addBadPort(Party party, int port) {
            var peer = other(party);
            var address = peer.stack.interfaceAddresses().getFirst().address().getHostAddress();
            var candidate = new IceCandidate("9" + port, 1, IceProtocol.UDP,
                    IceCandidate.computePriority(126, 30_000 + port % 1000, 1), address, port, IceCandidateType.HOST,
                    Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
            try {
                party.agent.addRemoteCandidate(candidate);
                context.note(party.side + " got a remote candidate on bad port " + port);
            } catch (IllegalArgumentException | IllegalStateException refused) {
                context.note(party.side + " refused a candidate on bad port " + port + ": " + refused.getMessage());
            }
        }

        /// Runs the trace until `done` holds or `limit` of virtual time passed, in steps of 10 ms with a moment of
        /// real time between them, for work that other threads carry (gathering, closing) and the clock must not
        /// outrun.
        private boolean drive(BooleanSupplier done, Duration limit) throws InterruptedException {
            var deadline = now() + limit.toNanos();
            while (true) {
                context.settle();
                if (done.getAsBoolean()) {
                    return true;
                }
                Thread.sleep(1);
                context.settle();
                if (done.getAsBoolean()) {
                    return true;
                }
                if (now() >= deadline) {
                    return false;
                }
                context.advance(Duration.ofMillis(10));
            }
        }

        private boolean mediaStarted;

        private void startMedia() {
            if (mediaStarted || config.mediaMillis() == 0) {
                return;
            }
            mediaStarted = true;
            scheduleMedia();
        }

        private void scheduleMedia() {
            context.scheduler().schedule(config.mediaMillis() * 1_000_000L, () -> {
                for (var party : parties.values()) {
                    if (party.closedAt == null) {
                        try {
                            send(party, 20);
                        } catch (IOException exception) {
                            context.note("media send failed: " + exception);
                        }
                    }
                }
                if (parties.values().stream().anyMatch(party -> party.closedAt == null)) {
                    scheduleMedia();
                }
            });
        }

        private void send(Party party, int argument) throws IOException {
            var selected = party.agent.selectedPair();
            if (party.closedAt != null || selected.isEmpty()) {
                return;
            }
            var datagram = new byte[argument + 1];
            // 0x80 opens an RTP packet, which no demultiplexer takes for STUN, DTLS or TURN (RFC 7983)
            datagram[0] = (byte) 0x80;
            var tag = ++counter;
            for (var index = 1; index < datagram.length; index++) {
                datagram[index] = (byte) (tag * 31 + index + (party.side == Side.A ? 0 : 7));
            }
            var consented = consented(party, selected.get());
            var before = monitor.dataOnWire(party.side, datagram);
            try {
                party.agent.send(ByteBuffer.wrap(datagram));
            } catch (IOException refused) {
                // an IceException without a selected pair, or a closed agent while another thread closes it
                context.note(party.side + " send refused: " + refused.getMessage());
                if (consented != null) {
                    api("ice.send-accepted", false, () -> party.side + " refused a send (" + refused.getMessage()
                            + ") while " + consented);
                }
                return;
            }
            if (consented != null) {
                api("ice.send-accepted", true, null);
            }
            synchronized (party.sent) {
                party.sent.add(datagram);
            }
            var copies = monitor.dataOnWire(party.side, datagram) - before;
            api("ice.data-sent", copies >= 1, () -> party.side + "'s agent accepted a send of " + datagram.length
                    + " bytes on " + selected.get() + " and put no copy of it on the wire");
            api("ice.data-once", copies <= 1, () -> party.side + "'s agent accepted a send of " + datagram.length
                    + " bytes on " + selected.get() + " and put " + copies + " copies of it on the wire");
        }

        /// {@return why a send on the selected pair must not be refused now, or `null` when it may be: the agent is
        /// `connected` or `completed`, not closing, polled its network twice since its last handover, and an
        /// authenticated response to its checks on the pair reached
        /// it less than 30 s ago (RFC 7675 section 5.1), with a millisecond for the order of one instant's tasks}
        private String consented(Party party, IceCandidatePair pair) {
            var state = party.agent.state();
            if (party.closing || state != IceTransportState.CONNECTED && state != IceTransportState.COMPLETED) {
                return null;
            }
            // the agent learns that its address moved only at its next network poll
            if (party.handoverAt != null && now() - party.handoverAt < 2 * NETWORK_POLL.toNanos()) {
                return null;
            }
            InetSocketAddress local;
            InetSocketAddress remote;
            try {
                local = pair.local().type() == IceCandidateType.RELAY ? new InetSocketAddress(InetAddress.ofLiteral(
                        pair.local().address()), pair.local().port()) : null;
                remote = new InetSocketAddress(InetAddress.ofLiteral(pair.remote().address()), pair.remote().port());
            } catch (IllegalArgumentException notLiteral) {
                return null;
            }
            var last = monitor.lastConsent(party.side, local, remote);
            var now = now();
            if (last.isEmpty() || now - last.getAsLong() >= CONSENT_EXPIRY.toNanos() - 1_000_000L) {
                return null;
            }
            return "the agent is " + state.value() + " on " + pair + ", whose last authenticated response reached it "
                    + (now - last.getAsLong()) / 1_000_000 + " ms before";
        }

        @Override
        public void apply(int operation, int argument) throws Exception {
            startMedia();
            judgeForged();
            var name = OPERATIONS.get(operation);
            var side = name.endsWith("-a") ? Side.A : Side.B;
            var party = parties.get(side);
            switch (name) {
                case "wait" -> {
                }
                case "send-a", "send-b" -> send(party, argument);
                case "outage-a", "outage-b" -> {
                    disturb(name);
                    party.outage = !party.outage;
                    if (party.outage) {
                        party.outageSince = now();
                    } else if (now() - party.outageSince >= SHORT_OUTAGE.toNanos()) {
                        longOutage = true;
                    }
                    network.link(side).setBlocked(party.outage);
                }
                case "restart-a", "restart-b" -> restart(party);
                case "rebind-a", "rebind-b" -> {
                    if (party.nat != null) {
                        disturb(name);
                        changes.add(new Change(side, false, false));
                        party.nat.rebind();
                    } else {
                        context.note(side + " sits behind no NAT");
                    }
                }
                case "handover-a", "handover-b" -> handover(party);
                case "role-a", "role-b" -> {
                    if (party.closedAt == null) {
                        disturb(name);
                        var role = party.agent.role() == IceRole.CONTROLLING ? IceRole.CONTROLLED
                                : IceRole.CONTROLLING;
                        party.agent.setRole(role);
                        monitor.roleSet(side, party.agent.role().value());
                    }
                }
                case "turn-stale" -> {
                    if (server != null) {
                        server.staleNonce();
                        context.note("the server's nonce went stale");
                    }
                }
                case "turn-restart" -> {
                    if (server != null && argument < 64) {
                        disturb(name);
                        server.restart();
                        monitor.serverRestarted();
                        relayLost = true;
                    }
                }
                case "close-a", "close-b" -> {
                    if (argument < 24 && party.closedAt == null) {
                        close(party);
                    }
                }
                case "bad-port" -> {
                    var ports = new ArrayList<>(new TreeSet<>(IceWireMonitor.FETCH_BAD_PORTS));
                    for (var each : parties.values()) {
                        if (each.closedAt == null) {
                            addBadPort(each, ports.get(argument % ports.size()));
                        }
                    }
                }
                case "forge" -> {
                    var which = argument % 3;
                    for (var each : parties.values()) {
                        if (each.closedAt == null && (which == 2 || (which == 0) == (each.side == Side.A))) {
                            forge(each);
                        }
                    }
                }
                case "end-of-candidates" -> {
                    if (config.deferEnd()) {
                        for (var each : parties.values()) {
                            if (each.closedAt == null && other(each).closedAt == null) {
                                endOfCandidates(each, currentUfrag(each));
                            }
                        }
                    }
                }
                default -> throw new IllegalArgumentException("operation " + operation);
            }
        }

        /// Starts an attacker on a new port of [#ATTACKER] and gives `party` its address as a remote candidate of the
        /// highest priority, so the agent checks it first and would nominate it once it took the pair for valid.
        private void forge(Party party) throws IOException {
            if (attackerStack == null) {
                attackerStack = new MemoryNetworkStack(network.network(), List.of(address(ATTACKER, 0)));
            }
            var forger = context.closeLater(new TraceForger(attackerStack, new InetSocketAddress(ATTACKER,
                    20_000 + forgeries++), FORGED_MAPPED));
            synchronized (party.forgers) {
                party.forgers.add(forger);
            }
            var candidate = new IceCandidate("7" + forger.address().getPort(), 1, IceProtocol.UDP,
                    IceCandidate.computePriority(126, 65_535, 1), ATTACKER.getHostAddress(), forger.address().getPort(),
                    IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
            try {
                party.agent.addRemoteCandidate(candidate);
                context.note(party.side + " got the attacker's candidate " + forger.address());
            } catch (IllegalArgumentException | IllegalStateException refused) {
                context.note(party.side + " refused the attacker's candidate: " + refused.getMessage());
            }
            var impostor = context.closeLater(new TraceRequestForger(attackerStack, new InetSocketAddress(ATTACKER,
                    30_000 + forgeries)));
            synchronized (party.impostors) {
                party.impostors.add(impostor);
            }
            impersonate(party, impostor, 0);
        }

        /// Sends `party` a request as its peer, from `impostor`, with the USERNAME and role of the peer's last check
        /// the wire showed, then again every [#IMPOSTOR_INTERVAL] until the party starts closing.
        private void impersonate(Party party, TraceRequestForger impostor, int sequence) {
            if (party.closing) {
                return;
            }
            monitor.lastCheck(party.side.other()).ifPresent(check -> impostor.forge(check.target(), check.username(),
                    check.role(), check.tieBreaker(), sequence));
            context.scheduler().schedule(IMPOSTOR_INTERVAL.toNanos(), () -> impersonate(party, impostor,
                    sequence + 1));
        }

        /// {@return whether a candidate is at the address of an impostor}
        private static boolean impostorAddress(IceCandidate candidate, TraceRequestForger impostor) {
            return candidate.address().equals(impostor.address().getAddress().getHostAddress())
                    && candidate.port() == impostor.address().getPort();
        }

        /// {@return whether a candidate is at the address of an attacker or the address its successes name}
        private boolean forgedAddress(IceCandidate candidate) {
            return candidate.address().equals(ATTACKER.getHostAddress())
                    || candidate.address().equals(FORGED_MAPPED.getAddress().getHostAddress());
        }

        /// Judges `ice.forged-response` on each open agent an attacker already answered: no pair to an attacker is
        /// valid, nominated or selected, and no local candidate is at the forged mapped address.
        private void judgeForged() {
            for (var party : parties.values()) {
                if (party.closedAt != null) {
                    continue;
                }
                judgeImpostors(party);
                if (forged(party) == 0) {
                    continue;
                }
                var statistics = party.agent.statistics();
                var accepted = statistics.pairs().stream().filter(pair -> forgedAddress(pair.pair().remote())
                        && (pair.state() == IceCandidatePairState.SUCCEEDED || pair.nominated() || pair.selected()))
                        .toList();
                var learned = statistics.localCandidates().stream().filter(this::forgedAddress).toList();
                api("ice.forged-response", accepted.isEmpty() && learned.isEmpty(), () -> party.side + " took "
                        + forged(party) + " forged successes for real: " + (accepted.isEmpty() ? "" : "pairs "
                        + accepted.stream().map(pair -> pair.pair() + " " + pair.state().value()
                        + (pair.nominated() ? " nominated" : "") + (pair.selected() ? " selected" : "")).toList())
                        + (learned.isEmpty() ? "" : " local candidates " + learned));
            }
        }

        /// Judges `ice.forged-request` on an open agent its impostors sent requests to: no remote candidate at an
        /// impostor's address, and no pair to one that succeeded, is nominated or selected.
        private void judgeImpostors(Party party) {
            List<TraceRequestForger> impostors;
            synchronized (party.impostors) {
                impostors = List.copyOf(party.impostors);
            }
            for (var impostor : impostors) {
                if (impostor.sent() == 0) {
                    continue;
                }
                var statistics = party.agent.statistics();
                var learned = statistics.remoteCandidates().stream()
                        .filter(candidate -> impostorAddress(candidate, impostor)).toList();
                var accepted = statistics.pairs().stream().filter(pair -> impostorAddress(pair.pair().remote(),
                        impostor) && (pair.state() == IceCandidatePairState.SUCCEEDED || pair.nominated()
                        || pair.selected())).toList();
                api("ice.forged-request", learned.isEmpty() && accepted.isEmpty(), () -> party.side + " took "
                        + impostor.sent() + " forged requests from " + impostor.address() + " for real: "
                        + (learned.isEmpty() ? "" : "remote candidates " + learned) + (accepted.isEmpty() ? ""
                        : " pairs " + accepted.stream().map(pair -> pair.pair() + " " + pair.state().value()
                        + (pair.nominated() ? " nominated" : "") + (pair.selected() ? " selected" : "")).toList()));
            }
        }

        /// {@return how many forged successes the attackers of a side sent}
        private long forged(Party party) {
            synchronized (party.forgers) {
                return party.forgers.stream().mapToLong(TraceForger::forged).sum();
            }
        }

        private void disturb(String what) {
            lastDisturbance = now();
            monitor.disturbance(what);
            context.note("disturbance " + what);
        }

        private void restart(Party offerer) throws InterruptedException {
            var answerer = other(offerer);
            if (offerer.closedAt != null || answerer.closedAt != null) {
                return;
            }
            disturb("restart-" + offerer.side);
            var offer = fresh(offerer);
            synchronized (this) {
                offerer.parameters = offer;
                offerer.endSent = false;
            }
            monitor.credentials(offerer.side, offer.usernameFragment(), offer.password());
            monitor.epoch(offerer.side);
            synchronized (offerer.candidatesGathered) {
                offerer.localRestarts.add(now());
            }
            offerer.agent.restart(offer);
            var answer = fresh(answerer);
            synchronized (this) {
                answerer.parameters = answer;
                answerer.endSent = false;
            }
            monitor.credentials(answerer.side, answer.usernameFragment(), answer.password());
            monitor.epoch(answerer.side);
            synchronized (answerer.candidatesGathered) {
                answerer.localRestarts.add(now());
            }
            // restart() clears the remote parameters, so the answerer restarts before it takes the offer's
            answerer.agent.restart(answer);
            answerer.agent.setRemoteParameters(offer);
            answerer.remoteParametersAt.add(new long[]{now()});
            offerer.agent.setRemoteParameters(answer);
            offerer.remoteParametersAt.add(new long[]{now()});
            relayLost = false;
            longOutage = false;
            changes.clear();
            drive(() -> gathered(offerer) && gathered(answerer), Duration.ofSeconds(10));
        }

        private IceParameters fresh(Party party) {
            var generated = IceParameters.generate();
            return new IceParameters(generated.usernameFragment(), generated.password(),
                    party.agent.localParameters().lite());
        }

        private void handover(Party party) {
            if (party.closedAt != null) {
                return;
            }
            disturb("handover-" + party.side);
            boolean open;
            synchronized (this) {
                open = !party.endSent;
            }
            changes.add(new Change(party.side, true, open));
            monitor.epoch(party.side);
            party.addressIndex++;
            party.handoverAt = now();
            var prefix = party.nat == null ? party.side == Side.A ? "192.0.2." : "198.51.100."
                    : party.side == Side.A ? "10.0.0." : "10.1.0.";
            var base = party.nat == null && party.side == Side.B ? 8 : 0;
            var host = InetAddress.ofLiteral(prefix + (base + party.addressIndex));
            network.register(party.side, host);
            party.stack.setInterfaces(List.of(address(host, 0)));
            context.note(party.side + " moved to " + host.getHostAddress());
        }

        private void close(Party party) throws InterruptedException {
            disturb("close-" + party.side);
            closedAny = true;
            party.closing = true;
            var closer = Thread.ofPlatform().daemon().name("trace-close-" + party.side).start(party.agent::close);
            var returned = drive(() -> !closer.isAlive(), Duration.ofSeconds(10));
            api("ice.close-returns", returned, () -> party.side + "'s close() did not return within 10 virtual "
                    + "seconds");
            if (!returned) {
                closer.join(Duration.ofSeconds(5));
            }
            party.closedAt = now();
            monitor.closed(party.side);
        }

        @Override
        public void check() throws Exception {
            startMedia();
            context.settle();
            var a = parties.get(Side.A);
            var b = parties.get(Side.B);
            if (longCall && !closedAny && !relayLost) {
                context.note("the call runs " + LONG_CALL.toMinutes() + " minutes, the clock paced by real time");
                paceByRealTime(LONG_CALL);
            }
            var paths = paths();
            var pathExists = paths.direct() || paths.relay();
            var lossless = context.scenario().forward().lossPermille() == 0
                    && context.scenario().backward().lossPermille() == 0;
            // under virtual time the TURN refresher, which waits on real time, refreshes nothing, so a relayed path
            // lives only until the server lets the first permission lapse; a direct path that survives on its own
            // does not need it
            var relayHorizon = !longCall && paths.relay() && !paths.direct()
                    && now() + RECOVERY.toNanos() > START_NANOS + RELAY_HORIZON.toNanos();
            if (relayHorizon) {
                context.note("liveness not judged: the run outlasts the " + RELAY_HORIZON.toSeconds() + " s a relay "
                        + "keeps its permissions without the real-time refresher");
            }
            var live = !closedAny && lossless && !a.outage && !b.outage && pathExists && !relayHorizon;
            if (live) {
                var deadline = lastDisturbance + RECOVERY.toNanos();
                if (deadline > now()) {
                    context.advance(Duration.ofNanos(deadline - now()));
                }
                checkLiveness(a, b);
            } else {
                context.note("liveness not judged: closed=" + closedAny + " lossless=" + lossless + " outage="
                        + (a.outage || b.outage) + " long outage=" + longOutage + " path=" + pathExists
                        + " changes=" + changes);
            }
            for (var party : List.of(a, b)) {
                if (party.closedAt == null) {
                    checkCandidates(party);
                }
            }
            context.settle();
            judgeForged();
            var window = quietWindow(lossless);
            for (var party : List.of(a, b)) {
                if (party.closedAt == null) {
                    close(party);
                }
            }
            context.advance(Duration.ofSeconds(60));
            for (var party : List.of(a, b)) {
                checkStates(party);
                checkReceived(party, window);
                checkAttackers(party);
            }
            monitor.finish(now());
            if (tally != null) {
                synchronized (tally) {
                    tally.run();
                    tally.add(monitor.counts());
                    API_RULES.forEach((rule, source) -> {
                        var count = apiCounts.getOrDefault(rule, new long[2]);
                        tally.add(rule, source, count[0], count[1]);
                    });
                }
            }
            try {
                monitor.check();
            } catch (TraceViolation violation) {
                violations.addFirst(violation);
            }
            if (!violations.isEmpty()) {
                monitor.journal().forEach(line -> context.log().record("wire", line));
                monitor.violations().forEach(line -> context.log().record("broken", line));
                violations.forEach(violation -> context.log().record("broken", violation.getMessage()));
                // every rule broken, with its count, so a known-failure row can name the whole symptom
                var broken = new java.util.TreeMap<>(monitor.broken());
                apiCounts.forEach((rule, count) -> {
                    if (count[1] > 0) {
                        broken.put(rule, (int) count[1]);
                    }
                });
                var first = violations.getFirst();
                throw new TraceViolation(first.check(), first.getMessage().substring(first.check().length() + 2)
                        + " [broken: " + broken + "]", broken.keySet());
            }
        }

        /// {@return the paths on which the agents can reach each other again without an ICE restart, by the NAT model of
        /// RFC 4787 and what signaling may still carry: the configuration's paths, less what the changes since the last
        /// restart took away}
        ///
        /// A side that moved after its end of candidates, or whose NAT rebound, can be reached at its new address only
        /// through a peer that accepts packets from an address it never contacted: a public peer or one behind an
        /// endpoint-independent filter (full cone), or an address-dependent one (restricted cone) when the side's
        /// public IP stayed the same, behind its NAT. A rebinding also invalidates the side's allocation, which the
        /// server keys by the old 5-tuple. A moved lite peer, which sends no checks, is reachable only through trickle.
        /// An outage of 20 s or more may outlast consent (RFC 7675 5.1), after which only a restart recovers.
        private Paths paths() {
            if (longOutage) {
                return new Paths(false, false);
            }
            var direct = config.directPath();
            var relay = config.servers() && config.goodPassword() && !relayLost;
            for (var change : changes) {
                var moved = parties.get(change.side());
                var peer = other(moved);
                if (change.handover() && change.trickleOpen()) {
                    continue;
                }
                if (config.liteB() && change.side() == Side.B) {
                    return new Paths(false, false);
                }
                var peerNat = peer.side == Side.A ? config.natA() : config.natB();
                var accepts = peerNat == null || peerNat == MemoryNetworkStack.NatType.FULL_CONE
                        || peerNat == MemoryNetworkStack.NatType.RESTRICTED_CONE && moved.nat != null;
                direct &= accepts;
                if (!change.handover()) {
                    relay = false;
                }
            }
            return new Paths(direct, relay);
        }

        /// Moves the clock with real time, in steps of 50 ms, so the threads that wait on real time (the TURN
        /// refresher) keep pace with the timers on the trace's scheduler.
        private void paceByRealTime(Duration length) throws InterruptedException {
            var start = System.nanoTime();
            var from = now();
            while (now() - from < length.toNanos()) {
                Thread.sleep(50);
                var target = from + Math.min(length.toNanos(), System.nanoTime() - start);
                if (target > now()) {
                    context.advance(Duration.ofNanos(target - now()));
                }
            }
        }

        private void checkLiveness(Party a, Party b) {
            var connected = connected(a) && connected(b);
            api("ice.reconnects", connected, () -> "a path exists, yet " + RECOVERY.toSeconds() + " s after the last "
                    + "disturbance the agents are " + a.agent.state() + " and " + b.agent.state() + " (selected "
                    + a.agent.selectedPair().map(Object::toString).orElse("none") + " and "
                    + b.agent.selectedPair().map(Object::toString).orElse("none") + ")");
            if (!connected) {
                return;
            }
            var pairA = a.agent.selectedPair();
            var pairB = b.agent.selectedPair();
            var mirrored = pairA.isPresent() && pairB.isPresent() && sees(a, pairA.get().local(), pairB.get().remote())
                    && sees(b, pairB.get().local(), pairA.get().remote());
            api("ice.mirrored", mirrored, () -> "the selected pairs are " + pairA.map(Object::toString).orElse("none")
                    + " and " + pairB.map(Object::toString).orElse("none") + ", which are no mirror images");
            if (!config.liteB()) {
                api("ice.roles-resolve", a.agent.role() != b.agent.role(), () -> "both agents end "
                        + a.agent.role());
            }
        }

        /// {@return whether the peer's remote candidate is how a local candidate looks from the peer: the relayed or
        /// public address itself, or for a host behind a NAT, an address of the NAT}
        private boolean sees(Party party, IceCandidate local, IceCandidate remote) {
            if (local.type() == IceCandidateType.RELAY || party.nat == null) {
                return local.address().equals(remote.address()) && local.port() == remote.port();
            }
            return remote.address().equals(party.nat.publicAddress().getHostAddress());
        }

        private boolean connected(Party party) {
            var state = party.agent.state();
            return (state == IceTransportState.CONNECTED || state == IceTransportState.COMPLETED)
                    && party.agent.selectedPair().isPresent();
        }

        private void checkCandidates(Party party) {
            var byGeneration = new HashMap<String, List<IceCandidate>>();
            for (var candidate : party.agent.localCandidates()) {
                byGeneration.computeIfAbsent(candidate.usernameFragment().orElse(""), _ -> new ArrayList<>())
                        .add(candidate);
            }
            for (var candidates : byGeneration.values()) {
                for (var i = 0; i < candidates.size(); i++) {
                    for (var j = i + 1; j < candidates.size(); j++) {
                        var first = candidates.get(i);
                        var second = candidates.get(j);
                        if (first.component() != second.component()) {
                            continue;
                        }
                        api("ice.candidates", first.priority() != second.priority(), () -> party.side + " has two "
                                + "candidates of priority " + first.priority() + ": " + first + " and " + second);
                        var same = first.type() == second.type() && first.protocol() == second.protocol()
                                && base(first).equals(base(second));
                        api("ice.candidates", same == first.foundation().equals(second.foundation()), () -> party.side
                                + " has candidates " + first + " and " + second + (same ? " of one type, base and "
                                + "protocol with different foundations" : " that differ in type, base or protocol "
                                + "and share a foundation"));
                    }
                }
            }
        }

        /// {@return the IP address of a candidate's base: its own for a host or relayed candidate, its related
        /// address for a reflexive one}
        private static String base(IceCandidate candidate) {
            return switch (candidate.type()) {
                case HOST, RELAY -> candidate.address();
                case SERVER_REFLEXIVE, PEER_REFLEXIVE -> candidate.relatedAddress()
                        .map(address -> address.getAddress().getHostAddress()).orElse(candidate.address());
            };
        }

        private void checkStates(Party party) {
            List<StateAt> states;
            synchronized (party.states) {
                states = List.copyOf(party.states);
            }
            for (var index = 0; index < states.size(); index++) {
                var at = states.get(index);
                var previous = index == 0 ? null : states.get(index - 1);
                if (previous != null && previous.state() == IceTransportState.CLOSED) {
                    api("ice.w3c-states", false, () -> party.side + " turned " + at.state() + " after closed");
                }
                if (previous != null && previous.state() == IceTransportState.FAILED
                        && at.state() != IceTransportState.CLOSED) {
                    var restarted = party.remoteParametersAt.stream().anyMatch(time -> time[0] >= previous.nanos()
                            && time[0] <= at.nanos());
                    api("ice.w3c-states", restarted, () -> party.side + " left failed for " + at.state() + " at "
                            + at.nanos() / 1_000_000 + " ms without an ICE restart");
                }
                if (at.state() == IceTransportState.COMPLETED) {
                    // an event at the instant of a restart may belong to the generation before it: the listener
                    // hears of it after the restart call
                    var generationStart = lastStrictlyBefore(party.remoteParametersAt.stream().map(time -> time[0])
                            .toList(), at.nanos());
                    List<Long> ends;
                    synchronized (party.endOfCandidates) {
                        ends = List.copyOf(party.endOfCandidates);
                    }
                    var ended = ends.stream().anyMatch(time -> time >= generationStart && time <= at.nanos());
                    var gatheredAt = gatheringCompletedBetween(party, generationStart, at.nanos());
                    api("ice.w3c-states", ended && gatheredAt, () -> party.side + " turned completed at "
                            + at.nanos() / 1_000_000 + " ms" + (ended ? "" : " before the end of candidates of its "
                            + "generation reached it") + (gatheredAt ? "" : " while still gathering"));
                }
                if (at.state() == IceTransportState.FAILED) {
                    var generationStart = lastStrictlyBefore(party.remoteParametersAt.stream().map(time -> time[0])
                            .toList(), at.nanos());
                    boolean none;
                    synchronized (party.candidatesGathered) {
                        var since = lastBefore(party.localRestarts, at.nanos());
                        none = party.candidatesGathered.stream().noneMatch(time -> time >= since && time <= at.nanos());
                    }
                    api("ice.pac", none || at.nanos() - generationStart >= PAC.toNanos() - 1_000_000L, () -> party.side
                            + " turned failed " + (at.nanos() - generationStart) / 1_000_000 + " ms after its remote "
                            + "parameters arrived, before the 39.5 s PAC timer ran out");
                }
            }
        }

        /// {@return whether gathering completed at some point from `from` to `to`: a later regathering of the same
        /// instant may follow it, and which the state event belongs to is not ordered}
        private boolean gatheringCompletedBetween(Party party, long from, long to) {
            synchronized (party.gathering) {
                return party.gathering.stream().anyMatch(event -> event.state() == IceGatheringState.COMPLETE
                        && event.nanos() >= from && event.nanos() <= to);
            }
        }

        private static long lastStrictlyBefore(List<Long> times, long nanos) {
            var last = Long.MIN_VALUE;
            for (var time : times) {
                if (time < nanos) {
                    last = Math.max(last, time);
                }
            }
            return last == Long.MIN_VALUE ? lastBefore(times, nanos) : last;
        }

        private static long lastBefore(List<Long> times, long nanos) {
            var last = Long.MIN_VALUE;
            for (var time : times) {
                if (time <= nanos) {
                    last = Math.max(last, time);
                }
            }
            return last == Long.MIN_VALUE ? 0 : last;
        }

        /// {@return the virtual time from which to the closes `ice.data-delivered` counts the copies delivered, or
        /// `null` when the run does not judge it: something was lost or disturbed, an agent closed early, or the two
        /// agents are not both connected now}
        private long[] quietWindow(boolean lossless) {
            var a = parties.get(Side.A);
            var b = parties.get(Side.B);
            if (!lossless || lastDisturbance != 0 || closedAny || !connected(a) || !connected(b)) {
                context.note("ice.data-delivered not judged: lossless=" + lossless + " disturbed="
                        + (lastDisturbance != 0) + " closed=" + closedAny + " connected=" + (connected(a)
                        && connected(b)));
                return null;
            }
            var settled = 0L;
            for (var party : List.of(a, b)) {
                synchronized (party.changesAt) {
                    for (var at : party.changesAt) {
                        settled = Math.max(settled, at);
                    }
                }
            }
            // a copy routed in the last instant before the closes may still wait in a socket when the close stops the
            // deliveries
            var from = settled + DATA_SETTLE.toNanos();
            var to = now() - 50_000_000L;
            return from < to ? new long[]{from, to} : null;
        }

        private void checkReceived(Party party, long[] window) {
            var peer = other(party);
            var sent = new HashSet<String>();
            synchronized (peer.sent) {
                for (var datagram : peer.sent) {
                    sent.add(Arrays.toString(datagram));
                }
            }
            List<Received> received;
            synchronized (party.received) {
                received = List.copyOf(party.received);
            }
            var receivedCounts = new HashMap<ByteBuffer, Integer>();
            for (var datagram : received) {
                api("ice.data-intact", sent.contains(Arrays.toString(datagram.bytes())), () -> party.side
                        + " received a datagram of " + datagram.bytes().length + " bytes that the peer never sent");
                if (party.closedAt != null) {
                    api("ice.receiver-after-close", datagram.nanos() <= party.closedAt, () -> party.side
                            + "'s receiver got a datagram " + (datagram.nanos() - party.closedAt) / 1_000_000
                            + " ms after close returned");
                }
                receivedCounts.merge(ByteBuffer.wrap(datagram.bytes()), 1, Integer::sum);
            }
            var delivered = monitor.dataDelivered(party.side);
            receivedCounts.forEach((content, count) -> {
                var copies = delivered.getOrDefault(content, List.of()).size();
                api("ice.data-once", count <= copies, () -> party.side + "'s receiver got a datagram of "
                        + content.remaining() + " bytes " + count + " times, though the network delivered " + copies
                        + " copies of it toward the agent");
            });
            if (window == null) {
                return;
            }
            delivered.forEach((content, times) -> {
                var inWindow = times.stream().filter(time -> time >= window[0] && time <= window[1]).count();
                if (inWindow == 0) {
                    return;
                }
                var count = receivedCounts.getOrDefault(content, 0);
                api("ice.data-delivered", count >= inWindow, () -> party.side + "'s receiver got a datagram of "
                        + content.remaining() + " bytes " + count + " times, though the network delivered " + inWindow
                        + " copies of it toward the agent from " + window[0] / 1_000_000 + " to " + window[1] / 1_000_000
                        + " ms, on settled pairs with nothing lost or disturbed");
            });
        }

        /// Judges what the attackers of a side saw: no data, and no selected pair of theirs.
        private void checkAttackers(Party party) {
            List<TraceRequestForger> impostors;
            synchronized (party.impostors) {
                impostors = List.copyOf(party.impostors);
            }
            for (var impostor : impostors) {
                if (impostor.sent() == 0) {
                    continue;
                }
                api("ice.forged-request", impostor.successes() == 0 && impostor.otherErrors().isEmpty()
                        && impostor.requests() == 0 && impostor.data() == 0, () -> party.side + " answered "
                        + impostor.sent() + " requests forged from " + impostor.address() + " with "
                        + impostor.successes() + " successes, errors " + impostor.otherErrors() + " other than 400 "
                        + "and 401, " + impostor.requests() + " checks and " + impostor.data() + " datagrams of data");
            }
            List<TraceForger> forgers;
            synchronized (party.forgers) {
                forgers = List.copyOf(party.forgers);
            }
            for (var forger : forgers) {
                if (forger.forged() == 0) {
                    continue;
                }
                api("ice.forged-response", forger.data() == 0, () -> party.side + " sent " + forger.data()
                        + " datagrams of data to the attacker at " + forger.address() + ", which answered its checks "
                        + "with " + forger.forged() + " forged successes");
            }
            List<IceCandidatePair> selections;
            synchronized (party.forgedSelections) {
                selections = List.copyOf(party.forgedSelections);
            }
            if (!forgers.isEmpty()) {
                api("ice.forged-response", selections.isEmpty(), () -> party.side + " selected " + selections
                        + ", a pair to an attacker whose successes were forged");
            }
        }

        private void api(String rule, boolean holds, java.util.function.Supplier<String> problem) {
            var count = apiCounts.computeIfAbsent(rule, _ -> new long[2]);
            count[0]++;
            if (!holds) {
                count[1]++;
                violations.add(new TraceViolation(rule, problem.get() + " (" + API_RULES.get(rule) + ")"));
            }
        }

        @Override
        public void close() {
            for (var party : parties.values()) {
                if (party.agent != null) {
                    party.agent.close();
                }
            }
        }
    }

    private static NetworkInterfaceAddress address(InetAddress address, int index) {
        return new NetworkInterfaceAddress("eth" + index, address, 24, false, false, false);
    }
}
