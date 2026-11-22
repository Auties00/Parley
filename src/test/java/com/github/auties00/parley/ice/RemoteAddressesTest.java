package com.github.auties00.parley.ice;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [RemoteAddresses#publicOnly()] against IPv6 forms of IPv4 addresses and the special-purpose IPv6 ranges: an
/// embedding of an IPv4 address passes exactly when the IPv4 address does, and the ranges that are not globally
/// reachable never pass. The fuzz case draws IPv4 addresses from a fixed seed, biased toward the reserved ranges.
@DisplayName("RemoteAddresses.publicOnly")
class RemoteAddressesTest {
    /// One address of every reserved IPv4 range, the cloud metadata address first.
    private static final List<String> RESERVED_IPV4 = List.of("169.254.169.254", "10.0.1.0", "172.16.0.1",
            "192.168.1.1", "100.64.0.1", "127.0.0.1", "0.0.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1", "192.0.0.1");

    private static boolean passes(InetAddress address) {
        return RemoteAddresses.publicOnly().test(new InetSocketAddress(address, 9));
    }

    private static boolean passes(String literal) {
        return passes(InetAddress.ofLiteral(literal));
    }

    /// {@return the IPv6 address with `prefix` and the IPv4 address `ipv4` written from byte `offset`}
    private static InetAddress embed(byte[] prefix, byte[] ipv4, int offset) throws UnknownHostException {
        var bytes = new byte[16];
        System.arraycopy(prefix, 0, bytes, 0, prefix.length);
        System.arraycopy(ipv4, 0, bytes, offset, 4);
        return InetAddress.getByAddress(bytes);
    }

    @ParameterizedTest
    @ValueSource(strings = {"64:ff9b:1::a9fe:a9fe", "64:ff9b:1:a9fe:a9:fe00::", "64:ff9b:1::808:808", "::a9fe:a9fe",
            "::808:808", "2002:a9fe:a9fe::1", "2002:0a00:0001::1", "100::1", "2001::a9fe:a9fe", "2001:0:4136:e378::1",
            "2001:2::1", "3fff::1", "5f00::1", "::ffff:0:a9fe:a9fe", "fec0::1"})
    @DisplayName("refuses the internal IPv6 forms and the special-purpose ranges")
    void refused(String literal) {
        assertFalse(passes(literal), literal);
    }

    @ParameterizedTest
    @ValueSource(strings = {"2606:4700::1111", "2001:4860:4860::8888", "2002:808:808::1", "64:ff9b::808:808",
            "::ffff:0:808:808", "2a00:1450::1"})
    @DisplayName("passes global IPv6 addresses and embeddings of global IPv4 ones")
    void passed(String literal) {
        assertTrue(passes(literal), literal);
    }

    @Test
    @DisplayName("an embedded IPv4 address passes in 64:ff9b::/96, 2002::/16 and ::ffff:0:0:0/96 exactly when it passes alone")
    void embeddingsFollowTheIpv4Verdict() throws UnknownHostException {
        var nat64 = new byte[]{0x00, 0x64, (byte) 0xFF, (byte) 0x9B};
        var sixToFour = new byte[]{0x20, 0x02};
        var translated = new byte[]{0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF};
        var localUse = new byte[]{0x00, 0x64, (byte) 0xFF, (byte) 0x9B, 0x00, 0x01};
        var random = FuzzInputs.random(0x5EED_0009L);
        var reserved = RESERVED_IPV4.stream().map(literal -> InetAddress.ofLiteral(literal).getAddress()).toList();
        for (var round = 0; round < FuzzInputs.iterations(50_000); round++) {
            var ipv4 = new byte[4];
            if (round % 2 == 0) {
                // a reserved address with its host part randomised, so every range is hit throughout
                var base = reserved.get(random.nextInt(reserved.size()));
                System.arraycopy(base, 0, ipv4, 0, 4);
                ipv4[3] = (byte) random.nextInt(256);
            } else {
                random.nextBytes(ipv4);
            }
            var expected = passes(InetAddress.getByAddress(ipv4));
            assertEquals(expected, passes(embed(nat64, ipv4, 12)), "64:ff9b::/96 of " + InetAddress.getByAddress(ipv4));
            assertEquals(expected, passes(embed(sixToFour, ipv4, 2)), "2002::/16 of " + InetAddress.getByAddress(ipv4));
            assertEquals(expected, passes(embed(translated, ipv4, 12)), "::ffff:0:0:0/96 of " + InetAddress.getByAddress(ipv4));
            assertFalse(passes(embed(new byte[0], ipv4, 12)), "::/96 of " + InetAddress.getByAddress(ipv4));
            for (var offset : new int[]{6, 8, 12}) {
                assertFalse(passes(embed(localUse, ipv4, offset)), "64:ff9b:1::/48 of " + InetAddress.getByAddress(ipv4));
            }
        }
    }
}
