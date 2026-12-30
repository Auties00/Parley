package com.github.auties00.parley.turn;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkStack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/// The literals of RFC 8656 a TURN client keeps: the refresh intervals of its permissions, channels and allocations
/// against the lifetimes the server grants, and the channel numbers a ChannelData message may carry.
///
/// The refresh intervals are measured on the wire, by the requests a test server receives from a client connected
/// with the production timers (no timer is given), on a clock the test moves one second at a time: after each second
/// the client is made to look at its timers again (a `CreatePermission` for a new peer wakes its refresh thread), and
/// the first second after which the server sees a refresh of the permission, the channel or the allocation is its
/// interval. The server grants the 10-minute lifetime of RFC 8656 section 7.2. The channel numbers a client binds are
/// read by the test server from its ChannelBind requests, binding a new peer each time until the client reports that
/// every number is bound; the numbers a ChannelData header may carry are found by offering every number from `0x3000`
/// to `0x6000` in one (RFC 8656 section 12.4: the channel number, then the 16-bit length of the data) and seeing which
/// the client takes for one.
@DisplayName("TURN literals")
@Timeout(300)
class TurnLiteralsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The longest the measurement moves the clock: past the refresh of a channel bound at [#CHANNEL_SECOND] and kept
    /// for the 10 minutes of RFC 8656 section 12.
    private static final int SECONDS = 720;

    /// The second the channel is bound at: late enough that the permission its binding installs (RFC 8656 section
    /// 12.2) comes due after the measured permission's own refresh, whatever that refresh interval is below 300 s.
    private static final int CHANNEL_SECOND = 100;

    /// The intervals measured on the wire, once for the class.
    private static volatile Intervals intervals;

    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(TurnLiteralsTest.class, Probes.of()
                .value("turn.permission.refresh", () -> Duration.ofSeconds(intervals().permission()))
                .value("turn.channel.refresh", () -> Duration.ofSeconds(intervals().channel()))
                .value("turn.allocation.margin", () -> Duration.ofSeconds(intervals().allocationMargin()))
                .value("turn.channel.min", () -> boundRange()[0])
                .value("turn.channel.max", () -> boundRange()[1])
                .value("turn.channel-data.min", () -> channelRange()[0])
                .value("turn.channel-data.max", () -> channelRange()[1]));
    }

    /// The refresh intervals of a client with the production timers, in seconds of its clock.
    ///
    /// @param permission       from a `CreatePermission` to its refresh
    /// @param channel          from a `ChannelBind` to its refresh
    /// @param allocationMargin the allocation's lifetime left when it was refreshed
    record Intervals(long permission, long channel, long allocationMargin) {
    }

    private static synchronized Intervals intervals() throws Exception {
        if (intervals == null) {
            intervals = measure();
        }
        return intervals;
    }

    /// Measures the three intervals on the wire.
    private static Intervals measure() throws Exception {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var threads = new CopyOnWriteArrayList<Thread>();
        var base = Thread.ofVirtual().name("turn-literals-", 0).factory();
        var stack = NetworkStack.system(task -> {
            var thread = base.newThread(task);
            threads.add(thread);
            return thread;
        });
        try (var server = TestTurnServer.start();
             var peer = new java.net.DatagramSocket(0, InetAddress.getLoopbackAddress());
             var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(), stack, clock,
                     TIMEOUT)) {
            var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
            var allocatedAt = now.get();
            var permissionPeer = InetAddress.getByAddress(new byte[]{(byte) 192, 0, 2, 1});
            allocation.createPermission(permissionPeer, TIMEOUT);
            var permissionAt = now.get();
            var channelPeer = (InetSocketAddress) peer.getLocalSocketAddress();
            var channelAt = -1L;
            settle(threads, server);
            var permissions = server.permissionRequests();
            var binds = server.channelBinds();
            var refreshes = server.refreshes();
            long permission = -1;
            long channel = -1;
            long allocationRefresh = -1;
            for (var second = 1; second <= SECONDS && (permission < 0 || channel < 0 || allocationRefresh < 0);
                 second++) {
                now.addAndGet(Duration.ofSeconds(1).toNanos());
                // a new peer in another block of RFC 5737, so its own refresh never comes due before the ones measured
                var nudge = InetAddress.getByAddress(new byte[]{(byte) 198, 51, (byte) (second >>> 8), (byte) second});
                allocation.createPermission(nudge, TIMEOUT);
                permissions++;
                if (second == CHANNEL_SECOND) {
                    allocation.bindChannel(channelPeer, TIMEOUT);
                    channelAt = now.get();
                    binds++;
                }
                settle(threads, server);
                if (permission < 0 && server.permissionRequests() > permissions) {
                    permission = (now.get() - permissionAt) / 1_000_000_000L;
                }
                permissions = server.permissionRequests();
                if (channel < 0 && channelAt >= 0 && server.channelBinds() > binds) {
                    channel = (now.get() - channelAt) / 1_000_000_000L;
                }
                if (allocationRefresh < 0 && server.refreshes() > refreshes) {
                    allocationRefresh = (now.get() - allocatedAt) / 1_000_000_000L;
                }
            }
            if (permission < 0 || channel < 0 || allocationRefresh < 0) {
                throw new AssertionError("no refresh seen within " + SECONDS + " s: permission " + permission
                        + ", channel " + channel + ", allocation " + allocationRefresh);
            }
            return new Intervals(permission, channel, Duration.ofMinutes(10).toSeconds() - allocationRefresh);
        }
    }

    /// Waits until the client's threads are all parked and the server's counts stop moving, so every request the
    /// last clock step caused has reached the server before the clock moves again.
    private static void settle(List<Thread> threads, TestTurnServer server) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        var last = -1L;
        var quiet = 0;
        while (System.nanoTime() < deadline) {
            var busy = threads.stream().anyMatch(thread -> thread.isAlive()
                    && thread.getState() == Thread.State.RUNNABLE);
            var counts = server.permissionRequests() * 1_000_000L + server.channelBinds() * 1_000L
                    + server.refreshes();
            if (!busy && counts == last) {
                if (++quiet >= 3) {
                    return;
                }
            } else {
                quiet = 0;
            }
            last = counts;
            Thread.sleep(3);
        }
        throw new AssertionError("the TURN client never settled");
    }

    /// The smallest and largest channel number the client asked the server to bind, once for the class.
    private static volatile int[] bound;

    /// {@return the smallest and largest channel number a client asks a server to bind, binding a new peer each time
    /// until it reports that every channel number is bound: where the allowed range of RFC 8656 section 12 governs
    /// the client, the numbers it puts on the wire, read by the server, not by the client}
    private static synchronized int[] boundRange() throws Exception {
        if (bound == null) {
            try (var server = TestTurnServer.start();
                 var client = TurnClient.connect(server.turnServer(TurnTransport.UDP), server.credentials(),
                         NetworkStack.system(Thread.ofVirtual().name("turn-channels-", 0).factory()),
                         MonotonicClock.system(), TIMEOUT)) {
                var allocation = client.allocate(TurnAllocationOptions.IPV4, TIMEOUT);
                String refusal = null;
                // one more peer than the range holds numbers, so a client that never runs out is seen too
                for (var index = 0; index <= 0x1000 && refusal == null; index++) {
                    // peers of RFC 2544's benchmarking block, 198.18.0.0/15
                    var peer = new InetSocketAddress(InetAddress.getByAddress(new byte[]{(byte) 198, (byte) 18,
                            (byte) (index >>> 8), (byte) index}), 9);
                    try {
                        allocation.bindChannel(peer, TIMEOUT);
                    } catch (TurnException exception) {
                        refusal = exception.getMessage();
                    }
                }
                var requested = server.channelNumbersRequested();
                if (requested.isEmpty()) {
                    throw new AssertionError("the client bound no channel");
                }
                bound = new int[]{requested.stream().mapToInt(Integer::intValue).min().orElseThrow(),
                        requested.stream().mapToInt(Integer::intValue).max().orElseThrow()};
            }
        }
        return bound;
    }

    /// {@return the smallest and largest channel number a ChannelData header is read with}
    private static int[] channelRange() {
        var low = -1;
        var high = -1;
        for (var channel = 0x3000; channel <= 0x6000; channel++) {
            var header = ByteBuffer.allocate(8).putShort((short) channel).putShort((short) 4).putInt(0).flip();
            if (ChannelData.isChannelData(header)) {
                if (low < 0) {
                    low = channel;
                }
                high = channel;
            }
        }
        return new int[]{low, high};
    }
}
