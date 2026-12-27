package com.github.auties00.parley.ice;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.Scheduler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

/// The literals of RFC 8445, RFC 7675, RFC 8839 and the Fetch bad port list an ICE agent must keep: the pacing of
/// its checks, their first retransmission, the size of its checklist, the consent schedule and expiry, the form of
/// its credentials and the ports it never checks.
///
/// The timing rows run the agents on a [DeterministicScheduler] and stamp every datagram with the scheduler's time
/// as it leaves, so an interval is exact and no real clock is read. STUN requests are recognised from their first
/// bytes (type `0x0001`, the magic cookie) without Parley's decoder.
@DisplayName("ICE literals")
@Timeout(300)
class IceLiteralsTest {
    /// The ports of the Fetch Standard's bad port list, copied from the specification's table.
    private static final List<Integer> FETCH_BAD_PORTS = List.of(0, 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25,
            37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137,
            139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587,
            601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665,
            6666, 6667, 6668, 6669, 6679, 6697, 10080);

    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(IceLiteralsTest.class, Probes.of()
                .value("ice.pacing.ta", () -> lone().pacing())
                .value("ice.rto.initial", () -> lone().retransmission())
                .value("ice.checklist.max-pairs", IceLiteralsTest::checkedPairs)
                .value("ice.consent.interval.min", () -> consent().minimum())
                .value("ice.consent.interval.max", () -> consent().maximum())
                .value("ice.consent.interval.mean", () -> consent().mean())
                .value("ice.consent.interval.spread", () -> consent().spread())
                .value("ice.consent.samples", () -> consent().samples())
                .value("ice.consent.once-only", () -> consent().repeatedTransactions())
                .value("ice.consent.expiry", IceLiteralsTest::consentLifetime)
                .value("ice.ufrag.length", () -> IceParameters.generate().usernameFragment().length())
                .value("ice.pwd.length", () -> IceParameters.generate().password().length())
                .value("ice.credentials.non-ice-chars", IceLiteralsTest::nonIceChars)
                .value("ice.bad-ports.list", IceLiteralsTest::badPorts)
                .value("ice.bad-ports.dropped", IceLiteralsTest::droppedOnBadPorts));
    }

    private static NetworkInterfaceAddress address(String ip) {
        return new NetworkInterfaceAddress("eth0", InetAddress.ofLiteral(ip), 24, false, false, false);
    }

    /// A datagram as it left, stamped with the scheduler's time.
    private record Stamped(long nanos, InetSocketAddress from, InetSocketAddress to, byte[] bytes) {
        boolean isBindingRequest() {
            return bytes.length >= 20 && bytes[0] == 0x00 && bytes[1] == 0x01
                    && ByteBuffer.wrap(bytes).getInt(4) == 0x2112A442;
        }

        String transaction() {
            return java.util.HexFormat.of().formatHex(bytes, 8, 20);
        }
    }

    /// A network on a deterministic scheduler whose every datagram is stamped as it leaves, and dropped when
    /// `blocked` says so.
    private static final class Clocked {
        private final DeterministicScheduler scheduler = Scheduler.deterministic();
        private final MemoryNetworkStack.Network network = new MemoryNetworkStack.Network();
        private final List<Stamped> sent = new CopyOnWriteArrayList<>();
        private volatile java.util.function.Predicate<Stamped> blocked = _ -> false;

        Clocked() {
            network.drop(datagram -> {
                var stamped = new Stamped(scheduler.nanos(), datagram.from(), datagram.to(), datagram.bytes());
                sent.add(stamped);
                return blocked.test(stamped);
            });
        }

        ParleyRuntime runtime() {
            return ParleyRuntime.builder().scheduler(scheduler).build();
        }

        MemoryNetworkStack stack(String ip) {
            return new MemoryNetworkStack(network, List.of(address(ip)));
        }

        /// Waits until no datagram has left for a few milliseconds of real time, so the readers handled what arrived.
        void settle() throws InterruptedException {
            var last = -1;
            var stableSince = System.nanoTime();
            while (true) {
                var now = sent.size();
                if (now != last) {
                    last = now;
                    stableSince = System.nanoTime();
                } else if (System.nanoTime() - stableSince > 3_000_000L) {
                    return;
                }
                Thread.sleep(1);
            }
        }

        /// Runs every task due up to `targetNanos`, one due time at a time, letting the network settle between them,
        /// and stops early when `done` holds.
        void runUntil(long targetNanos, BooleanSupplier done) throws InterruptedException {
            settle();
            while (!done.getAsBoolean()) {
                var next = scheduler.nextDueNanos();
                if (next.isEmpty() || next.getAsLong() > targetNanos) {
                    scheduler.advanceTo(targetNanos);
                    settle();
                    return;
                }
                scheduler.advanceTo(Math.max(next.getAsLong(), scheduler.nanos()));
                settle();
            }
        }
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out");
            }
            Thread.sleep(5);
        }
    }

    /// The first check to each of two remote candidates and the first retransmission, of an agent no peer answers.
    private record Lone(Duration pacing, Duration retransmission) {
    }

    private static Lone lone() throws Exception {
        var clocked = new Clocked();
        var events = new CopyOnWriteArrayList<IceEvent>();
        try (var agent = IceAgent.builder().runtime(clocked.runtime()).networkStack(clocked.stack("10.0.0.1"))
                .role(IceRole.CONTROLLING).tcpCandidates(false).eventListener(events::add).build()) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            agent.setRemoteParameters(IceParameters.generate());
            agent.addRemoteCandidate(IceCandidate.parse("candidate:1 1 udp 2130706431 10.0.0.2 9000 typ host"));
            agent.addRemoteCandidate(IceCandidate.parse("candidate:2 1 udp 2130706175 10.0.0.3 9000 typ host"));
            agent.endOfRemoteCandidates();
            var start = clocked.scheduler.nanos();
            clocked.runUntil(start + Duration.ofSeconds(5).toNanos(), () -> requestsTo(clocked, "10.0.0.2").size() >= 2
                    && !requestsTo(clocked, "10.0.0.3").isEmpty());
            var toFirst = requestsTo(clocked, "10.0.0.2");
            var toSecond = requestsTo(clocked, "10.0.0.3");
            if (toFirst.size() < 2 || toSecond.isEmpty()) {
                throw new AssertionError("the agent sent " + toFirst.size() + " and " + toSecond.size() + " checks");
            }
            return new Lone(Duration.ofNanos(toSecond.getFirst().nanos() - toFirst.getFirst().nanos()),
                    Duration.ofNanos(toFirst.get(1).nanos() - toFirst.getFirst().nanos()));
        }
    }

    private static List<Stamped> requestsTo(Clocked clocked, String ip) {
        var requests = new ArrayList<Stamped>();
        for (var datagram : clocked.sent) {
            if (datagram.to().getAddress().getHostAddress().equals(ip) && datagram.isBindingRequest()) {
                requests.add(datagram);
            }
        }
        return requests;
    }

    /// {@return the number of distinct candidate pairs an agent with two local and sixty remote candidates checks}
    private static int checkedPairs() throws Exception {
        var clocked = new Clocked();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var stack = new MemoryNetworkStack(clocked.network, List.of(address("10.0.0.1"), address("10.0.1.1")));
        try (var agent = IceAgent.builder().runtime(clocked.runtime()).networkStack(stack)
                .role(IceRole.CONTROLLING).tcpCandidates(false).eventListener(events::add).build()) {
            agent.gather();
            await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
            agent.setRemoteParameters(IceParameters.generate());
            for (var index = 0; index < 60; index++) {
                agent.addRemoteCandidate(IceCandidate.parse("candidate:" + index + " 1 udp " + (2130706431 - index)
                        + " 10.0.2." + (index + 2) + " 9000 typ host"));
            }
            agent.endOfRemoteCandidates();
            clocked.runUntil(clocked.scheduler.nanos() + Duration.ofSeconds(30).toNanos(), () -> false);
            var pairs = new HashSet<String>();
            for (var datagram : clocked.sent) {
                if (datagram.isBindingRequest()) {
                    pairs.add(datagram.from() + ">" + datagram.to());
                }
            }
            return pairs.size();
        }
    }

    /// Two agents connected on one deterministic network, the controlling one at `10.0.0.1`.
    private record Connected(Clocked clocked, IceAgent controlling, IceAgent controlled, IceCandidatePair pair)
            implements AutoCloseable {
        @Override
        public void close() {
            controlling.close();
            controlled.close();
        }
    }

    private static Connected connect() throws Exception {
        var clocked = new Clocked();
        var events = new CopyOnWriteArrayList<IceEvent>();
        var controlling = IceAgent.builder().runtime(clocked.runtime()).networkStack(clocked.stack("10.0.0.1"))
                .role(IceRole.CONTROLLING).tcpCandidates(false).eventListener(events::add).build();
        var controlledEvents = new CopyOnWriteArrayList<IceEvent>();
        var controlled = IceAgent.builder().runtime(clocked.runtime()).networkStack(clocked.stack("10.0.0.2"))
                .role(IceRole.CONTROLLED).tcpCandidates(false).eventListener(controlledEvents::add).build();
        controlling.gather();
        controlled.gather();
        await(() -> events.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE))
                && controlledEvents.contains(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE)));
        controlling.setRemoteParameters(controlled.localParameters());
        controlled.setRemoteParameters(controlling.localParameters());
        for (var candidate : controlled.localCandidates()) {
            controlling.addRemoteCandidate(candidate);
        }
        for (var candidate : controlling.localCandidates()) {
            controlled.addRemoteCandidate(candidate);
        }
        controlling.endOfRemoteCandidates();
        controlled.endOfRemoteCandidates();
        clocked.runUntil(clocked.scheduler.nanos() + Duration.ofSeconds(30).toNanos(),
                () -> controlling.state() == IceTransportState.CONNECTED && controlled.state() == IceTransportState.CONNECTED
                        && controlling.selectedPair().isPresent());
        if (controlling.selectedPair().isEmpty()) {
            controlling.close();
            controlled.close();
            throw new AssertionError("the agents did not connect: " + controlling.state() + ", " + controlled.state());
        }
        return new Connected(clocked, controlling, controlled, controlling.selectedPair().orElseThrow());
    }

    /// The intervals between the consent checks the controlling agent sends on its selected pair.
    private record Consent(List<Long> intervals, int repeatedTransactions) {
        Duration minimum() {
            return Duration.ofNanos(intervals.stream().mapToLong(Long::longValue).min().orElseThrow());
        }

        Duration maximum() {
            return Duration.ofNanos(intervals.stream().mapToLong(Long::longValue).max().orElseThrow());
        }

        Duration mean() {
            return Duration.ofNanos((long) intervals.stream().mapToLong(Long::longValue).average().orElseThrow());
        }

        Duration spread() {
            return maximum().minus(minimum());
        }

        int samples() {
            return intervals.size();
        }
    }

    /// The consent checks of one run, shared by the rows that read it.
    private static volatile Consent consent;

    private static Consent consent() throws Exception {
        var cached = consent;
        if (cached != null) {
            return cached;
        }
        synchronized (IceLiteralsTest.class) {
            if (consent == null) {
                consent = measureConsent();
            }
            return consent;
        }
    }

    private static Consent measureConsent() throws Exception {
        try (var connected = connect()) {
            var clocked = connected.clocked();
            var from = new InetSocketAddress(InetAddress.ofLiteral(connected.pair().local().address()), connected.pair().local().port());
            var to = new InetSocketAddress(InetAddress.ofLiteral(connected.pair().remote().address()), connected.pair().remote().port());
            // the checks of the first two seconds may still be ICE's own (nomination); consent runs after them
            var from0 = clocked.scheduler.nanos() + Duration.ofSeconds(2).toNanos();
            clocked.runUntil(clocked.scheduler.nanos() + Duration.ofMinutes(10).toNanos(), () -> false);
            var times = new ArrayList<Long>();
            var transactions = new ArrayList<String>();
            for (var datagram : clocked.sent) {
                if (datagram.nanos() >= from0 && datagram.isBindingRequest() && datagram.from().equals(from)
                        && datagram.to().equals(to)) {
                    times.add(datagram.nanos());
                    transactions.add(datagram.transaction());
                }
            }
            var intervals = new ArrayList<Long>();
            for (var index = 1; index < times.size(); index++) {
                intervals.add(times.get(index) - times.get(index - 1));
            }
            if (intervals.isEmpty()) {
                throw new AssertionError("no consent checks in ten minutes");
            }
            return new Consent(intervals, transactions.size() - new TreeSet<>(transactions).size());
        }
    }

    /// {@return how long the controlling agent may still send on its pair after the last response it received:
    /// the first send at that time plus exactly 30 seconds is refused, the one a millisecond before is not}
    private static Duration consentLifetime() throws Exception {
        try (var connected = connect()) {
            var clocked = connected.clocked();
            var agent = connected.controlling();
            var local = connected.pair().local();
            var remoteIp = connected.pair().remote().address();
            clocked.runUntil(clocked.scheduler.nanos() + Duration.ofSeconds(3).toNanos(), () -> false);
            var cut = new AtomicBoolean(true);
            clocked.blocked = datagram -> cut.get() && datagram.from().getAddress().getHostAddress().equals(remoteIp);
            // the last datagram the controlling agent received from its peer left just before the cut
            var lastReceived = -1L;
            for (var datagram : clocked.sent) {
                if (datagram.from().getAddress().getHostAddress().equals(remoteIp)
                        && datagram.to().getAddress().getHostAddress().equals(local.address())) {
                    lastReceived = Math.max(lastReceived, datagram.nanos());
                }
            }
            var payload = ByteBuffer.wrap(new byte[]{(byte) 0x80, 0, 0, 1});
            var justBefore = lastReceived + Duration.ofSeconds(30).toNanos() - Duration.ofMillis(1).toNanos();
            clocked.runUntil(justBefore, () -> false);
            if (!sends(agent, payload)) {
                return Duration.ofNanos(clocked.scheduler.nanos() - lastReceived);
            }
            var step = lastReceived + Duration.ofSeconds(30).toNanos();
            while (step < lastReceived + Duration.ofSeconds(60).toNanos()) {
                clocked.runUntil(step, () -> false);
                if (!sends(agent, payload)) {
                    return Duration.ofNanos(step - lastReceived);
                }
                step += Duration.ofMillis(100).toNanos();
            }
            return Duration.ofSeconds(60);
        }
    }

    private static boolean sends(IceAgent agent, ByteBuffer payload) {
        try {
            agent.send(payload.duplicate());
            return true;
        } catch (IOException exception) {
            return false;
        }
    }

    /// {@return how many characters of a thousand generated credentials are no `ice-char` of RFC 8839}
    private static int nonIceChars() {
        var allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        var wrong = 0;
        for (var index = 0; index < 1000; index++) {
            var parameters = IceParameters.generate();
            for (var character : (parameters.usernameFragment() + parameters.password()).toCharArray()) {
                if (allowed.indexOf(character) < 0) {
                    wrong++;
                }
            }
        }
        return wrong;
    }

    /// {@return every port from 0 to 65535 the agent treats as prohibited}
    private static List<Integer> badPorts() {
        var ports = new ArrayList<Integer>();
        for (var port = 0; port <= 65535; port++) {
            if (BadPorts.contains(port)) {
                ports.add(port);
            }
        }
        return ports;
    }

    /// {@return how many of the Fetch bad ports and their two neighbours an agent drops as remote candidates: the
    /// bad ports only, so the count equals the size of the list}
    private static long droppedOnBadPorts() throws Exception {
        var ports = new TreeSet<Integer>();
        for (var port : FETCH_BAD_PORTS) {
            ports.add(port);
            if (port > 0) {
                ports.add(port - 1);
            }
            ports.add(port + 1);
        }
        var dropped = 0L;
        var batch = new ArrayList<Integer>();
        for (var port : ports) {
            batch.add(port);
            if (batch.size() == 90) {
                dropped += droppedOf(batch);
                batch.clear();
            }
        }
        if (!batch.isEmpty()) {
            dropped += droppedOf(batch);
        }
        return dropped;
    }

    private static long droppedOf(List<Integer> ports) throws Exception {
        var network = new MemoryNetworkStack.Network();
        try (var agent = IceAgent.builder().networkStack(new MemoryNetworkStack(network, List.of(address("10.0.0.1"))))
                .role(IceRole.CONTROLLING).build()) {
            agent.setRemoteParameters(IceParameters.generate());
            var index = 0;
            for (var port : ports) {
                agent.addRemoteCandidate(IceCandidate.parse("candidate:" + index++ + " 1 udp 2130706431 10.0.0.2 "
                        + port + " typ host"));
            }
            return agent.statistics().remoteCandidatesDropped();
        }
    }
}
