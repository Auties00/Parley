package com.github.auties00.parley.peer;

import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidatePair;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers what counts as a new network route for the congestion controller when ICE selects another pair: a change
/// of either side's relay use, the local network address, the protocol or the address family starts the estimate
/// over, a move within one route does not.
@DisplayName("network route of a selected pair")
class RouteChangeTest {
    private static final String HOST = "1 1 udp 2122260223 192.0.2.1 5000 typ host";
    private static final String REMOTE_HOST = "1 1 udp 2122260223 198.51.100.1 6000 typ host";

    /// {@return a pair of two candidate attribute values}
    private static IceCandidatePair pair(String local, String remote) {
        return new IceCandidatePair(IceCandidate.parse(local), IceCandidate.parse(remote));
    }

    @ParameterizedTest(name = "{2}")
    @CsvSource(delimiter = '|', value = {
            "1 1 udp 1686052607 203.0.113.9 7000 typ srflx raddr 192.0.2.1 rport 5000|" + REMOTE_HOST
                    + "|false|a server-reflexive local candidate on the same base",
            HOST + "|1 1 udp 1686052607 198.51.100.7 6100 typ srflx raddr 10.0.0.1 rport 6000"
                    + "|false|another remote candidate of the same family",
            "1 1 udp 2122260223 192.0.2.2 5000 typ host|" + REMOTE_HOST + "|true|another local interface",
            "1 1 udp 41885439 203.0.113.50 3478 typ relay raddr 203.0.113.9 rport 7000|" + REMOTE_HOST
                    + "|true|a relayed local candidate",
            HOST + "|1 1 udp 41885439 203.0.113.60 3478 typ relay raddr 0.0.0.0 rport 0|true|a relayed remote",
            "1 1 tcp 1518280447 192.0.2.1 9 typ host tcptype active|" + REMOTE_HOST + "|true|TCP instead of UDP",
            "1 1 udp 2122260223 2001:db8::1 5000 typ host|1 1 udp 2122260223 2001:db8::2 6000 typ host"
                    + "|true|IPv6 instead of IPv4"})
    void routes(String local, String remote, boolean changed, String name) {
        var before = TransportBackend.routeOf(pair(HOST, REMOTE_HOST));
        assertEquals(changed, !before.equals(TransportBackend.routeOf(pair(local, remote))), name);
    }
}
