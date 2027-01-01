package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.harness.trace.Side;
import com.github.auties00.parley.harness.trace.TraceContext;
import com.github.auties00.parley.harness.trace.TraceSubject;
import com.github.auties00.parley.harness.trace.TraceViolation;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceException;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.net.MemoryNetworkStack;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/// Two full ICE agents, one controlling on side A and one controlled on side B, each with one IPv4 host address, over
/// a trace's network, exchanging their parameters and candidates at the start and data datagrams afterwards: the
/// reference subject of the trace harness, which the sequence fuzzers of ICE build on.
///
/// Operations: `wait` (the step's move of the clock only), `send-a` and `send-b` (the side's agent sends a datagram of
/// `argument + 1` bytes when it has a selected pair), `outage-a` and `outage-b` (the side's outgoing link drops
/// everything sent until the same operation again restores it). At the end of a run the subject restores a link still
/// blocked, and when both agents are connected each sends two more datagrams.
///
/// An outage window is a stretch of virtual time during which at least one link is blocked. A path keeps consent
/// when no direction loses datagrams on its own and every outage window is shorter than [#CONSENT_SAFE]: consent
/// expires 30 s after the last response (RFC 7675 section 5.1), and the last response before a window is at most one
/// consent interval (6 s at most, the same section) and a round trip (about 3 s at most on a trace's links) old.
///
/// Rules, each from outside Parley:
///
/// - `ice.clean-path-connects`: on a scenario whose directions impair nothing, both agents are connected within five
///   virtual seconds of the exchange (RFC 8445 section 6.1.4: one host pair, reachable both ways, whose first check
///   succeeds; five seconds hold the 50 ms pacing and the first retransmissions many times over);
/// - `ice.data-sent`: every datagram an agent's `send` accepted while the agent was connected is on the wire exactly
///   once, from the agent's address (RFC 8445 section 12.1: media goes out on the selected pair, and ICE neither
///   drops nor repeats it);
/// - `ice.data-intact`: every datagram an agent's receiver gets is one the other agent sent, byte for byte
///   (`DatagramTransport`: a datagram reaches the peer whole or not at all); in every scenario the receiver gets it
///   at most as many times as the network delivered it, and at least as many times as the network delivered it while
///   the receiver was connected with a selected pair (RFC 8445 section 12: a datagram from the selected pair's remote
///   address that is not STUN goes to the application, and ICE removes no duplicate), the network's own record of
///   every delivered copy being the count; and it arrives at least once when it was sent while both agents had a
///   selected pair, its direction loses nothing, its sender's link was not blocked when it was sent, and the path
///   kept consent;
/// - `ice.consent-survives-outage`: on a path that kept consent, once both agents were connected neither becomes
///   `FAILED`, and after the last outage window both are connected again within [#RECOVERY_LIMIT] (RFC 7675 section 5.1:
///   consent lasts 30 s after the last response; RFC 8445 section 6.1.3.1: one pair that keeps working);
/// - `ice.close-quiet`: once both agents are closed, their state is `CLOSED`, none of their sockets is still open, no
///   datagram waits at a socket nobody reads, and nothing is sent from their sockets in the 60 virtual seconds after
///   (`IceAgent.close`: every socket, connection and thread ends).
public final class IcePairSubject implements TraceSubject {
    private static final List<String> OPERATIONS = List.of("wait", "send-a", "send-b", "outage-a", "outage-b");

    /// The virtual time a clean path has to connect.
    private static final Duration CONNECT_LIMIT = Duration.ofSeconds(5);

    /// The longest outage window a path keeps consent through: 30 s of RFC 7675 less one consent interval of at most
    /// 6 s, a round trip of at most about 3 s on a trace's links (delay, jitter and hold each way) and a second to
    /// spare.
    static final Duration CONSENT_SAFE = Duration.ofSeconds(20);

    /// The virtual time the agents have after the last outage window to be connected again: the next consent check
    /// is at most 6 s away (RFC 7675 section 5.1), its answer a round trip of about 3 s, and a second to spare.
    static final Duration RECOVERY_LIMIT = Duration.ofSeconds(10);

    @Override
    public String name() {
        return "ice-pair";
    }

    @Override
    public List<String> operations() {
        return OPERATIONS;
    }

    @Override
    public List<String> calmOperations() {
        return List.of("wait", "send-a", "send-b");
    }

    @Override
    public Run start(TraceContext context) throws Exception {
        return new PairRun(context);
    }

    /// One datagram an agent sent.
    ///
    /// @param datagram the bytes
    /// @param side     the sender
    /// @param owed     whether the peer must receive it at least once, as far as the moment of sending tells: both
    ///                 agents had a selected pair, the sender's direction loses nothing and its link was not blocked
    /// @param connected whether the sender was connected when its `send` accepted the datagram
    private record Send(byte[] datagram, Side side, boolean owed, boolean connected) {
    }

    /// What the network did with the copies of one data datagram, counted as it delivered them.
    private static final class Deliveries {
        /// The copies the network handed to the receiving endpoint.
        private int delivered;

        /// The copies handed over while the receiver was connected with a selected pair, as last observed.
        private int whileReady;
    }

    /// One outage window, in virtual nanoseconds; `end` is `-1` while it lasts.
    private static final class Window {
        private final long start;
        private long end = -1;

        Window(long start) {
            this.start = start;
        }

        long length(long now) {
            return (end < 0 ? now : end) - start;
        }
    }

    /// One run.
    private static final class PairRun implements Run {
        private final TraceContext context;
        private final IceAgent a;
        private final IceAgent b;
        private final Received atA = new Received();
        private final Received atB = new Received();
        private final List<Send> sends = new ArrayList<>();
        private final List<Window> windows = new ArrayList<>();
        /// The sender of every data datagram, by its bytes, registered before the datagram can reach the network.
        private final Map<String, Side> dataSenders = new ConcurrentHashMap<>();
        /// The network's deliveries of every data datagram, by its bytes; guarded by itself.
        private final Map<String, Deliveries> deliveries = new HashMap<>();
        private int counter;
        private boolean bothConnected;
        private String failedAfterConnecting;
        /// Whether side A's agent was connected with a selected pair when the trace last looked, after an event: read
        /// by the network's deliveries, which may run inside an agent's send and so must not take an agent's lock.
        private volatile boolean readyA;
        /// The same, for side B.
        private volatile boolean readyB;

        PairRun(TraceContext context) throws Exception {
            this.context = context;
            var network = context.network();
            network.onDelivery(this::delivered);
            a = context.closeLater(agent(network.stack(Side.A, "10.0.0.1"), IceRole.CONTROLLING, atA));
            b = context.closeLater(agent(network.stack(Side.B, "10.0.1.1"), IceRole.CONTROLLED, atB));
            context.observe(this::observe);
            // one after the other: the agents bind their sockets on threads of their own, and the network hands out
            // ports in the order of the binds, so gathering both at once would let thread timing pick each agent's
            // port, and with it the bytes of every answer that echoes it, and a trace would not replay
            for (var agent : List.of(a, b)) {
                agent.gather();
                if (!agent.awaitGatheringComplete(Duration.ofSeconds(10))) {
                    throw new TraceViolation("ice.gathers", "host gathering did not complete within 10 s of real time");
                }
            }
            context.settle();
            a.setRemoteParameters(b.localParameters());
            b.setRemoteParameters(a.localParameters());
            for (var candidate : b.localCandidates()) {
                a.addRemoteCandidate(candidate);
            }
            for (var candidate : a.localCandidates()) {
                b.addRemoteCandidate(candidate);
            }
            a.endOfRemoteCandidates();
            b.endOfRemoteCandidates();
            context.note("exchanged " + a.localCandidates().size() + " and " + b.localCandidates().size()
                    + " candidates");
            var scenario = context.scenario();
            if (!scenario.forward().impairs() && !scenario.backward().impairs()) {
                var connected = context.await(() -> connected(a) && connected(b), CONNECT_LIMIT);
                TraceViolation.require(connected, "ice.clean-path-connects", () -> "on a path that impairs nothing "
                        + "the agents are " + a.state() + " and " + b.state() + " after " + CONNECT_LIMIT.toSeconds()
                        + " s (RFC 8445 6.1.4)");
            }
        }

        private IceAgent agent(MemoryNetworkStack stack, IceRole role, Received received) {
            return IceAgent.builder()
                    .runtime(context.runtime())
                    .networkStack(stack)
                    .role(role)
                    .tcpCandidates(false)
                    .receiver((packet, _) -> received.add(packet))
                    .build();
        }

        private static boolean connected(IceAgent agent) {
            var state = agent.state();
            return state == IceTransportState.CONNECTED || state == IceTransportState.COMPLETED;
        }

        /// Watches the agents after every event: whether each is ready to take data, whether both were connected,
        /// and the first `FAILED` after that.
        private void observe() {
            readyA = connected(a) && a.selectedPair().isPresent();
            readyB = connected(b) && b.selectedPair().isPresent();
            if (connected(a) && connected(b)) {
                bothConnected = true;
            } else if (bothConnected && failedAfterConnecting == null) {
                var failed = a.state() == IceTransportState.FAILED ? "A" : b.state() == IceTransportState.FAILED ? "B"
                        : null;
                if (failed != null) {
                    failedAfterConnecting = failed + " at " + context.scheduler().nanos() / 1_000_000 + " ms";
                }
            }
        }

        /// Counts a copy of a data datagram the network delivers, and whether its receiver was ready for it.
        private void delivered(MemoryNetworkStack.Sent sent) {
            var key = Arrays.toString(sent.bytes());
            var from = dataSenders.get(key);
            if (from == null || from != context.network().side(sent.from())) {
                return;
            }
            var ready = from == Side.A ? readyB : readyA;
            synchronized (deliveries) {
                var counted = deliveries.computeIfAbsent(key, _ -> new Deliveries());
                counted.delivered++;
                if (ready) {
                    counted.whileReady++;
                }
            }
        }

        @Override
        public void apply(int operation, int argument) throws Exception {
            switch (OPERATIONS.get(operation)) {
                case "wait" -> {
                }
                case "send-a" -> send(a, b, Side.A, argument);
                case "send-b" -> send(b, a, Side.B, argument);
                case "outage-a" -> toggle(Side.A);
                case "outage-b" -> toggle(Side.B);
                default -> throw new IllegalArgumentException("operation " + operation);
            }
        }

        private boolean anyBlocked() {
            return context.network().link(Side.A).blocked() || context.network().link(Side.B).blocked();
        }

        private void toggle(Side side) {
            var before = anyBlocked();
            var link = context.network().link(side);
            link.setBlocked(!link.blocked());
            var after = anyBlocked();
            var now = context.scheduler().nanos();
            if (!before && after) {
                windows.add(new Window(now));
            } else if (before && !after) {
                windows.getLast().end = now;
            }
        }

        private void send(IceAgent agent, IceAgent peer, Side side, int argument) throws IOException {
            if (agent.selectedPair().isEmpty()) {
                context.note("no selected pair to send on");
                return;
            }
            var datagram = new byte[argument + 1];
            // 0x80 opens an RTP packet, which no demultiplexer takes for STUN, DTLS or TURN (RFC 7983)
            datagram[0] = (byte) 0x80;
            var tag = ++counter;
            for (var index = 1; index < datagram.length; index++) {
                datagram[index] = (byte) (tag * 31 + index);
            }
            try {
                // the peer owes delivery only when it too has a selected pair, which RFC 8445 section 12 lets it
                // require before it takes media
                var peerReady = connected(peer) && peer.selectedPair().isPresent();
                var owed = peerReady && context.scenario().impairment(side).lossPermille() == 0
                        && !context.network().link(side).blocked();
                var connected = connected(agent);
                // known before the send, since an inline delivery reaches the network inside it
                dataSenders.put(Arrays.toString(datagram), side);
                agent.send(ByteBuffer.wrap(datagram));
                sends.add(new Send(datagram, side, owed, connected));
            } catch (IceException refused) {
                context.note("send refused: " + refused.getMessage());
            }
        }

        @Override
        public void check() throws Exception {
            context.settle();
            for (var side : List.of(Side.A, Side.B)) {
                if (context.network().link(side).blocked()) {
                    context.note("restoring the link of " + side + " at the end of the run");
                    toggle(side);
                }
            }
            var scenario = context.scenario();
            var now = context.scheduler().nanos();
            var keptConsent = scenario.forward().lossPermille() == 0 && scenario.backward().lossPermille() == 0
                    && windows.stream().allMatch(window -> window.length(now) < CONSENT_SAFE.toNanos());
            if (keptConsent && bothConnected) {
                var failed = failedAfterConnecting;
                TraceViolation.require(failed == null, "ice.consent-survives-outage", () -> failed + " became "
                        + "FAILED after both agents had connected, on a path that loses nothing on its own and whose "
                        + "outages lasted " + lengths(now) + " ms (RFC 7675 section 5.1: consent lasts 30 s)");
                if (!windows.isEmpty()) {
                    var back = context.await(() -> connected(a) && connected(b), RECOVERY_LIMIT);
                    TraceViolation.require(back, "ice.consent-survives-outage", () -> "the agents are " + a.state()
                            + " and " + b.state() + " " + RECOVERY_LIMIT.toSeconds() + " s after outages of "
                            + lengths(now) + " ms ended, on a path that loses nothing on its own (RFC 7675 section "
                            + "5.1, RFC 8445 section 6.1.3.1)");
                }
            }
            if (connected(a) && connected(b)) {
                for (var probe = 0; probe < 2; probe++) {
                    send(a, b, Side.A, context.random().nextInt(256));
                    send(b, a, Side.B, context.random().nextInt(256));
                }
            }
            var transit = Math.max(scenario.forward().maxTransitMillis(), scenario.backward().maxTransitMillis());
            context.advance(Duration.ofMillis(transit + 1));
            checkSent();
            checkData("B", atB, Side.A, keptConsent);
            checkData("A", atA, Side.B, keptConsent);
            a.close();
            b.close();
            context.settle();
            var sentAtClose = context.network().sent().size();
            TraceViolation.require(a.state() == IceTransportState.CLOSED && b.state() == IceTransportState.CLOSED,
                    "ice.close-quiet", () -> "after close the agents are " + a.state() + " and " + b.state());
            var open = context.network().network().openEndpoints();
            TraceViolation.require(open.isEmpty(), "ice.close-quiet", () -> "after both agents closed the sockets "
                    + open + " are still open");
            var unread = context.network().network().unread();
            TraceViolation.require(unread.isEmpty(), "ice.close-quiet", () -> "after both agents closed, datagrams "
                    + "wait at sockets nobody reads: " + unread);
            context.advance(Duration.ofSeconds(60));
            var after = context.network().sent().subList(sentAtClose, context.network().sent().size());
            TraceViolation.require(after.isEmpty(), "ice.close-quiet", () -> after.size()
                    + " datagrams sent after both agents closed, the first from " + after.getFirst().from());
        }

        /// {@return the lengths of the outage windows, in milliseconds}
        private List<Long> lengths(long now) {
            return windows.stream().map(window -> window.length(now) / 1_000_000).toList();
        }

        /// Checks that every datagram a connected agent's `send` accepted is on the wire once, from its side.
        private void checkSent() {
            var onWire = new HashMap<String, Integer>();
            for (var sent : context.network().sent()) {
                var key = Arrays.toString(sent.bytes());
                if (dataSenders.get(key) == context.network().side(sent.from())) {
                    onWire.merge(key, 1, Integer::sum);
                }
            }
            for (var send : sends) {
                if (!send.connected()) {
                    continue;
                }
                var times = onWire.getOrDefault(Arrays.toString(send.datagram()), 0);
                TraceViolation.require(times == 1, "ice.data-sent", () -> send.side() + " accepted a datagram of "
                        + send.datagram().length + " bytes while connected, and it is on the wire " + times
                        + " times, not once (RFC 8445 section 12.1)");
            }
        }

        private void checkData(String at, Received received, Side from, boolean keptConsent) {
            var counts = new HashMap<String, Integer>();
            var sentKeys = new HashSet<String>();
            for (var send : sends) {
                if (send.side() == from) {
                    sentKeys.add(Arrays.toString(send.datagram()));
                }
            }
            for (var datagram : received.all()) {
                var key = Arrays.toString(datagram);
                TraceViolation.require(sentKeys.contains(key), "ice.data-intact",
                        () -> at + " received a datagram of " + datagram.length + " bytes that no peer sent");
                counts.merge(key, 1, Integer::sum);
            }
            for (var send : sends) {
                if (send.side() != from) {
                    continue;
                }
                var key = Arrays.toString(send.datagram());
                var times = counts.getOrDefault(key, 0);
                var length = send.datagram().length;
                int delivered;
                int whileReady;
                synchronized (deliveries) {
                    var counted = deliveries.get(key);
                    delivered = counted == null ? 0 : counted.delivered;
                    whileReady = counted == null ? 0 : counted.whileReady;
                }
                TraceViolation.require(times <= delivered, "ice.data-intact", () -> at + " received a datagram of "
                        + length + " bytes " + times + " times, and the network delivered it " + delivered + " times");
                TraceViolation.require(times >= whileReady, "ice.data-intact", () -> at + " received a datagram of "
                        + length + " bytes " + times + " times, and the network delivered it " + whileReady + " times "
                        + "while " + at + " was connected with a selected pair (RFC 8445 section 12)");
                TraceViolation.require(times >= 1 || !send.owed() || !keptConsent, "ice.data-intact",
                        () -> at + " never received a datagram of " + length + " bytes, sent while both agents had a "
                                + "selected pair, on a direction that loses nothing and was not blocked, over a path "
                                + "that kept consent");
            }
        }

        @Override
        public void close() {
            a.close();
            b.close();
        }
    }

    /// The data datagrams an agent's receiver got, in order.
    private static final class Received {
        private final List<byte[]> datagrams = new ArrayList<>();

        synchronized void add(ByteBuffer packet) {
            var copy = new byte[packet.remaining()];
            packet.duplicate().get(copy);
            datagrams.add(copy);
        }

        synchronized List<byte[]> all() {
            return List.copyOf(datagrams);
        }
    }

    /// {@return the operations, for the subject's own tests}
    static Set<String> operationNames() {
        return Set.copyOf(OPERATIONS);
    }
}
