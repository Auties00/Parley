package com.github.auties00.parley.mdns;

import com.github.auties00.parley.net.MemoryNetworkStack;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the on-link source test the multicast DNS resolver and responder filter datagrams with (RFC 6762 section 11).
@DisplayName("OnLink.InterfaceSubnets")
class OnLinkTest {
    private static OnLink.InterfaceSubnets subnets(NetworkInterfaceAddress... addresses) {
        return new OnLink.InterfaceSubnets(new MemoryNetworkStack(new MemoryNetworkStack.Network(), List.of(addresses)));
    }

    private static NetworkInterfaceAddress address(String literal, int prefix, boolean virtual) {
        var address = InetAddress.ofLiteral(literal);
        return new NetworkInterfaceAddress("if0", address, prefix, false, address.isLinkLocalAddress(), virtual);
    }

    @Test
    @DisplayName("accepts the subnet of an interface with an ordinary prefix")
    void ordinarySubnet() {
        var test = subnets(address("192.168.1.5", 24, false), address("2001:db8:1:2::5", 64, false));
        assertTrue(test.test(InetAddress.ofLiteral("192.168.1.77")));
        assertTrue(test.test(InetAddress.ofLiteral("2001:db8:1:2::99")));
        assertFalse(test.test(InetAddress.ofLiteral("192.168.2.1")));
        assertFalse(test.test(InetAddress.ofLiteral("2001:db8:1:3::1")));
    }

    @Test
    @DisplayName("takes a zero prefix, as the stack reports an unknown one, as the interface's own address only")
    void zeroPrefix() {
        var test = subnets(address("10.0.0.5", 0, false), address("2001:db8::5", 0, false));
        assertFalse(test.test(InetAddress.ofLiteral("8.8.8.8")));
        assertFalse(test.test(InetAddress.ofLiteral("10.0.0.6")));
        assertFalse(test.test(InetAddress.ofLiteral("2606:4700::1111")));
        assertTrue(test.test(InetAddress.ofLiteral("10.0.0.5")));
        assertTrue(test.test(InetAddress.ofLiteral("2001:db8::5")));
    }

    @Test
    @DisplayName("takes a prefix wider than any link, such as a VPN's half of the default route, as the own address only")
    void broadPrefix() {
        var test = subnets(address("10.8.0.2", 1, true), address("2001:db8::2", 16, true));
        assertFalse(test.test(InetAddress.ofLiteral("8.8.8.8")));
        assertFalse(test.test(InetAddress.ofLiteral("2001:4860::8888")));
        var vpn = subnets(address("10.8.0.2", 8, true));
        assertTrue(vpn.test(InetAddress.ofLiteral("10.200.0.1")));
    }

    @Test
    @DisplayName("keeps accepting loopback and link-local sources")
    void loopbackAndLinkLocal() {
        var test = subnets(address("10.0.0.5", 0, false));
        assertTrue(test.test(InetAddress.ofLiteral("127.0.0.1")));
        assertTrue(test.test(InetAddress.ofLiteral("169.254.3.4")));
        assertTrue(test.test(InetAddress.ofLiteral("fe80::1")));
    }
}
