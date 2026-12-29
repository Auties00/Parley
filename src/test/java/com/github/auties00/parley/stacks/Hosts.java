package com.github.auties00.parley.stacks;

import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.Optional;

/// The machine's own addresses the stacks tests bind servers and listeners to.
final class Hosts {
    private Hosts() {
    }

    /// {@return the IPv4 address of the interface with the default route, else of an interface that is up and not
    /// loopback, preferring a site-local one}
    ///
    /// The default route's address is what connecting a UDP socket to a public address selects; connecting sends
    /// nothing. Every stack gathers a host candidate on it, which a loopback address would not give (pion and aioice
    /// leave loopback out by default).
    static Optional<InetAddress> hostAddress() throws SocketException {
        try (var probe = new DatagramSocket()) {
            probe.connect(new InetSocketAddress(InetAddress.ofLiteral("8.8.8.8"), 53));
            var local = probe.getLocalAddress();
            if (local instanceof Inet4Address && !local.isAnyLocalAddress() && !local.isLoopbackAddress()) {
                return Optional.of(local);
            }
        } catch (SocketException | java.io.UncheckedIOException exception) {
            // no default route: fall back to the interfaces
        }
        InetAddress fallback = null;
        for (var network : NetworkInterface.networkInterfaces().toList()) {
            if (!network.isUp() || network.isLoopback() || network.isVirtual()) {
                continue;
            }
            for (var address : network.inetAddresses().toList()) {
                if (address instanceof Inet4Address && !address.isLinkLocalAddress()) {
                    if (address.isSiteLocalAddress()) {
                        return Optional.of(address);
                    }
                    if (fallback == null) {
                        fallback = address;
                    }
                }
            }
        }
        return Optional.ofNullable(fallback);
    }

    /// {@return [#hostAddress()], failing the test when the machine has none}
    static InetAddress requireHostAddress() throws SocketException {
        return hostAddress().orElseThrow(() -> new AssertionError("the machine has no IPv4 address but loopback"));
    }
}
