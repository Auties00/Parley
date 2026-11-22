package com.github.auties00.parley.mdns;

import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.function.Predicate;

/// The tests of whether a source address is on a local link, which multicast DNS accepts traffic from only (RFC 6762
/// section 11): the resolver for answers, the responder for queries.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6762.html RFC 6762: Multicast DNS
final class OnLink {
    /// How long the interface prefixes of [InterfaceSubnets] are reused before they are enumerated again.
    private static final long PREFIX_REFRESH_NANOS = Duration.ofSeconds(10).toNanos();

    /// The shortest IPv4 prefix [InterfaceSubnets] takes as a link: a shorter one, such as the `0.0.0.0/1` halves of
    /// the default route some VPNs install, or the `/0` of an interface whose prefix the system did not report,
    /// covers addresses far beyond any link, so only the interface's own address is taken from it.
    static final int MIN_IPV4_PREFIX = 8;

    /// The shortest IPv6 prefix [InterfaceSubnets] takes as a link, for the reason of [#MIN_IPV4_PREFIX]; `/32` is
    /// the smallest block an internet registry allocates, never one link.
    static final int MIN_IPV6_PREFIX = 32;

    /// The sources accepted when the interfaces are not known: addresses that never leave a site, which is where a
    /// host on the local link sends from.
    static final Predicate<InetAddress> PRIVATE_SCOPE = address -> address.isLoopbackAddress()
            || address.isLinkLocalAddress() || address.isSiteLocalAddress()
            || (address instanceof Inet6Address && (address.getAddress()[0] & 0xFE) == 0xFC);

    private OnLink() {
    }

    /// Whether an address is on the link of a local interface: loopback, link-local, or inside the subnet of one of the
    /// stack's interface addresses, which are enumerated again at most every ten seconds. A prefix shorter than
    /// [#MIN_IPV4_PREFIX] or [#MIN_IPV6_PREFIX] covers only the interface's own address.
    static final class InterfaceSubnets implements Predicate<InetAddress> {
        /// The stack whose interfaces are read.
        private final NetworkStack stack;

        /// The interface addresses last read; guarded by this object.
        private List<NetworkInterfaceAddress> addresses = List.of();

        /// The [System#nanoTime()] of the last read; guarded by this object.
        private long readAt = Long.MIN_VALUE / 2;

        /// Creates the predicate.
        InterfaceSubnets(NetworkStack stack) {
            this.stack = stack;
        }

        @Override
        public boolean test(InetAddress source) {
            if (source.isLoopbackAddress() || source.isLinkLocalAddress()) {
                return true;
            }
            for (var local : current()) {
                if (sameSubnet(local.address(), source, linkPrefix(local))) {
                    return true;
                }
            }
            return false;
        }

        /// {@return the interface addresses, read again when the last read is older than ten seconds}
        private List<NetworkInterfaceAddress> current() {
            synchronized (this) {
                var now = System.nanoTime();
                if (now - readAt > PREFIX_REFRESH_NANOS) {
                    try {
                        addresses = stack.interfaceAddresses();
                    } catch (IOException _) {
                        addresses = List.of();
                    }
                    readAt = now;
                }
                return addresses;
            }
        }

        /// {@return the prefix length of the link of an interface address: its own, or the full address length when
        /// its own is too short to be a link}
        static int linkPrefix(NetworkInterfaceAddress local) {
            var bits = local.address().getAddress().length * 8;
            var minimum = local.address() instanceof Inet4Address ? MIN_IPV4_PREFIX : MIN_IPV6_PREFIX;
            return local.prefixLength() < minimum ? bits : local.prefixLength();
        }

        /// {@return whether two addresses of the same family share their first `prefixLength` bits}
        private static boolean sameSubnet(InetAddress local, InetAddress source, int prefixLength) {
            if ((local instanceof Inet4Address) != (source instanceof Inet4Address)) {
                return false;
            }
            var first = local.getAddress();
            var second = source.getAddress();
            var whole = prefixLength / 8;
            for (var index = 0; index < whole; index++) {
                if (first[index] != second[index]) {
                    return false;
                }
            }
            var rest = prefixLength % 8;
            if (rest == 0) {
                return true;
            }
            var mask = (0xFF << (8 - rest)) & 0xFF;
            return (first[whole] & mask) == (second[whole] & mask);
        }
    }
}
