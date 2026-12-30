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
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/// Two full ICE agents, one controlling on side A and one controlled on side B, each with one IPv4 host address, over
/// a trace's network, exchanging their parameters and candidates at the start and data datagrams afterwards: the
/// reference subject of the trace harness, which the sequence fuzzers of ICE build on.
///
/// Operations: `wait` (the step's move of the clock only), `send-a` and `send-b` (the side's agent sends a datagram of
/// `argument + 1` bytes when it has a selected pair), `outage-a` and `outage-b` (the side's outgoing link drops
/// everything until the same operation again restores it).
///
/// Rules, each from outside Parley:
///
/// - `ice.clean-path-connects`: on a scenario whose directions impair nothing, both agents are connected within five
///   virtual seconds of the exchange (RFC 8445 section 6.1.4: one host pair, reachable both ways, whose first check
///   succeeds; five seconds hold the 50 ms pacing and the first retransmissions many times over);
/// - `ice.data-intact`: every datagram an agent's receiver gets is one the other agent sent, byte for byte
///   (`DatagramTransport`: a datagram reaches the peer whole or not at all), and on a scenario that impairs nothing and
///   has no outage, every datagram sent while both agents had a selected pair arrives exactly once;
/// - `ice.close-quiet`: once both agents are closed, their state is `CLOSED` and nothing is sent from their sockets in
///   the 60 virtual seconds after (`IceAgent.close`: every socket, connection and thread ends).
public final class IcePairSubject implements TraceSubject {
    private static final List<String> OPERATIONS = List.of("wait", "send-a", "send-b", "outage-a", "outage-b");

    /// The virtual time a clean path has to connect.
    private static final Duration CONNECT_LIMIT = Duration.ofSeconds(5);

    @Override
    public String name() {
        return "ice-pair";
    }

    @Override
    public List<String> operations() {
        return OPERATIONS;
    }

    @Override
    public Run start(TraceContext context) throws Exception {
        return new PairRun(context);
    }

    /// One run.
    private static final class PairRun implements Run {
        private final TraceContext context;
        private final IceAgent a;
        private final IceAgent b;
        private final Received atA = new Received();
        private final Received atB = new Received();
        private final List<byte[]> sentByA = new ArrayList<>();
        private final List<byte[]> sentByB = new ArrayList<>();
        private final List<byte[]> owedByA = new ArrayList<>();
        private final List<byte[]> owedByB = new ArrayList<>();
        private boolean outage;
        private int counter;

        PairRun(TraceContext context) throws Exception {
            this.context = context;
            var network = context.network();
            a = context.closeLater(agent(network.stack(Side.A, "10.0.0.1"), IceRole.CONTROLLING, atA));
            b = context.closeLater(agent(network.stack(Side.B, "10.0.1.1"), IceRole.CONTROLLED, atB));
            a.gather();
            b.gather();
            if (!a.awaitGatheringComplete(Duration.ofSeconds(10)) || !b.awaitGatheringComplete(Duration.ofSeconds(10))) {
                throw new TraceViolation("ice.gathers", "host gathering did not complete within 10 s of real time");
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

        @Override
        public void apply(int operation, int argument) throws Exception {
            switch (OPERATIONS.get(operation)) {
                case "wait" -> {
                }
                case "send-a" -> send(a, b, sentByA, owedByA, argument);
                case "send-b" -> send(b, a, sentByB, owedByB, argument);
                case "outage-a" -> toggle(Side.A);
                case "outage-b" -> toggle(Side.B);
                default -> throw new IllegalArgumentException("operation " + operation);
            }
        }

        private void toggle(Side side) {
            var link = context.network().link(side);
            link.setBlocked(!link.blocked());
            outage = true;
        }

        private void send(IceAgent agent, IceAgent peer, List<byte[]> sent, List<byte[]> owed, int argument)
                throws IOException {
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
                agent.send(ByteBuffer.wrap(datagram));
                sent.add(datagram);
                if (peerReady) {
                    owed.add(datagram);
                }
            } catch (IceException refused) {
                context.note("send refused: " + refused.getMessage());
            }
        }

        @Override
        public void check() throws Exception {
            context.settle();
            checkData("B", atB, sentByA, owedByA);
            checkData("A", atA, sentByB, owedByB);
            a.close();
            b.close();
            context.settle();
            var sentAtClose = context.network().sent().size();
            TraceViolation.require(a.state() == IceTransportState.CLOSED && b.state() == IceTransportState.CLOSED,
                    "ice.close-quiet", () -> "after close the agents are " + a.state() + " and " + b.state());
            context.advance(Duration.ofSeconds(60));
            var after = context.network().sent().subList(sentAtClose, context.network().sent().size());
            TraceViolation.require(after.isEmpty(), "ice.close-quiet", () -> after.size()
                    + " datagrams sent after both agents closed, the first from " + after.getFirst().from());
        }

        private void checkData(String at, Received received, List<byte[]> sent, List<byte[]> owed) {
            var keys = new HashSet<String>();
            for (var datagram : sent) {
                keys.add(Arrays.toString(datagram));
            }
            var got = received.all();
            for (var datagram : got) {
                TraceViolation.require(keys.contains(Arrays.toString(datagram)), "ice.data-intact",
                        () -> at + " received a datagram of " + datagram.length + " bytes that no peer sent");
            }
            var scenario = context.scenario();
            if (!outage && !scenario.forward().impairs() && !scenario.backward().impairs()) {
                var counts = new java.util.HashMap<String, Integer>();
                for (var datagram : got) {
                    counts.merge(Arrays.toString(datagram), 1, Integer::sum);
                }
                for (var datagram : owed) {
                    var times = counts.getOrDefault(Arrays.toString(datagram), 0);
                    TraceViolation.require(times == 1, "ice.data-intact", () -> at + " received a datagram of "
                            + datagram.length + " bytes " + times + " times, sent once while both agents had a "
                            + "selected pair on a path that impairs nothing");
                }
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
