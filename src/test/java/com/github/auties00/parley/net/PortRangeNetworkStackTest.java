package com.github.auties00.parley.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.HashSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [NetworkStack#withPortRange(PortRange)] over the loopback interface: binds land in the range, a taken port is
/// skipped, a full range fails with a [BindException], and explicit ports are left alone.
@DisplayName("NetworkStack.withPortRange")
class PortRangeNetworkStackTest {
    private static final InetAddress LOOPBACK = InetAddress.ofLiteral("127.0.0.1");

    private static final NetworkStack SYSTEM = NetworkStack.system(Thread.ofVirtual().name("range-test-", 0).factory());

    @Test
    @DisplayName("binds UDP sockets and TCP listeners asked for on port 0 in the range, on distinct ports")
    void inRange() throws IOException {
        var range = new PortRange(46200, 46219);
        var stack = SYSTEM.withPortRange(range);
        var opened = new ArrayList<AutoCloseable>();
        try {
            var ports = new HashSet<Integer>();
            for (var index = 0; index < 4; index++) {
                var endpoint = stack.bindUdp(new InetSocketAddress(LOOPBACK, 0));
                opened.add(endpoint);
                assertTrue(range.contains(endpoint.localAddress().getPort()), endpoint.localAddress().toString());
                assertTrue(ports.add(endpoint.localAddress().getPort()));
            }
            var listener = stack.listenTcp(new InetSocketAddress(LOOPBACK, 0));
            opened.add(listener);
            assertTrue(range.contains(listener.localAddress().getPort()));
            var shared = stack.listenTcp(new InetSocketAddress(LOOPBACK, 0), true);
            opened.add(shared);
            assertTrue(range.contains(shared.localAddress().getPort()));
        } finally {
            closeAll(opened);
        }
    }

    @Test
    @DisplayName("skips taken ports and fails with a BindException once every port of the range is taken")
    void fullRange() throws IOException {
        var range = new PortRange(46230, 46233);
        var stack = SYSTEM.withPortRange(range);
        var opened = new ArrayList<AutoCloseable>();
        try {
            for (var index = 0; index < range.size(); index++) {
                opened.add(stack.bindUdp(new InetSocketAddress(LOOPBACK, 0)));
            }
            assertThrows(BindException.class, () -> stack.bindUdp(new InetSocketAddress(LOOPBACK, 0)));
        } finally {
            closeAll(opened);
        }
    }

    @Test
    @DisplayName("leaves a bind to an explicit port alone, and a second range replaces the first")
    void explicitPortAndRewrap() throws IOException {
        var stack = SYSTEM.withPortRange(new PortRange(46240, 46249));
        try (var free = SYSTEM.bindUdp(new InetSocketAddress(LOOPBACK, 0))) {
            var port = free.localAddress().getPort();
            free.close();
            try (var explicit = stack.bindUdp(new InetSocketAddress(LOOPBACK, port))) {
                assertEquals(port, explicit.localAddress().getPort());
            }
        }
        var rewrapped = stack.withPortRange(new PortRange(46250, 46259));
        assertEquals(SYSTEM.withPortRange(new PortRange(46250, 46259)), rewrapped);
        assertNotEquals(stack, rewrapped);
        try (var endpoint = rewrapped.bindUdp(new InetSocketAddress(LOOPBACK, 0))) {
            assertTrue(new PortRange(46250, 46259).contains(endpoint.localAddress().getPort()));
        }
    }

    @Test
    @DisplayName("refuses an empty or out-of-range port range")
    void invalidRange() {
        assertThrows(IllegalArgumentException.class, () -> new PortRange(0, 10));
        assertThrows(IllegalArgumentException.class, () -> new PortRange(10, 65536));
        assertThrows(IllegalArgumentException.class, () -> new PortRange(20, 10));
        assertEquals(1, new PortRange(5, 5).size());
    }

    /// Closes what a test opened.
    private static void closeAll(java.util.List<AutoCloseable> resources) {
        for (var resource : resources) {
            try {
                resource.close();
            } catch (Exception ignored) {
                // closing a test socket cannot fail the test
            }
        }
    }
}
