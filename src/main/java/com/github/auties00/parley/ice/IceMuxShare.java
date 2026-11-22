package com.github.auties00.parley.ice;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;

/// The share one ICE agent holds of an [IceUdpMux] or an [IceTcpMux]: the socket its host candidate uses, reached by
/// the requests that name one of the agent's local username fragments.
///
/// An agent holds at most one share of each mux for each address family, which every username fragment it had routes
/// to until the share closes: a mux cannot tell which of its addresses of one family a message was sent to, but the
/// family of the sender tells its two shares of a dual-stack mux apart.
sealed interface IceMuxShare permits IceUdpMux.Share, IceTcpMux.Share {
    /// Routes the requests that name `ufrag` to this share; does nothing once the share is closed.
    ///
    /// @throws IOException if another agent's share already claims `ufrag`
    void claim(String ufrag) throws IOException;

    /// Binds a remote address to this share once the agent authenticated a check or a response from it, so the
    /// remote's datagrams that name no agent reach this one; does nothing on a share that routes by connection.
    ///
    /// @param remote the address the authenticated message came from
    /// @return `false` when the address stays bound to another agent's open share, so the remote's datagrams that
    ///         name no agent do not reach this one; `true` otherwise
    boolean confirm(InetSocketAddress remote);

    /// {@return the mux the share belongs to}
    AutoCloseable mux();

    /// {@return the address the share's candidate reports: its host address and the mux's port}
    InetSocketAddress localAddress();

    /// {@return whether a mux socket bound to `bound` receives the traffic sent to `address`}
    ///
    /// A socket bound to a host address receives only that address's traffic; one bound to `0.0.0.0` the traffic of
    /// every IPv4 address; one bound to `::` the traffic of every address, since the system stack binds a dual-stack
    /// socket there.
    ///
    /// @param bound   the address the mux's socket is bound to
    /// @param address a host address
    static boolean covers(InetAddress bound, InetAddress address) {
        if (!bound.isAnyLocalAddress()) {
            return bound.equals(address);
        }
        return !(bound instanceof Inet4Address) || address instanceof Inet4Address;
    }

    /// {@return whether the share is open}
    boolean isOpen();

    /// Closes the share and forgets every route to it; calling it again has no effect.
    void close();
}
