package com.github.auties00.parley.net;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ThreadFactory;

/// Opens every socket Parley uses and supplies every thread it starts.
///
/// ICE host candidates, STUN and TURN servers, ICE-TCP and multicast DNS all reach the network through the stack
/// an application passes, so an application can route TURN over TCP or TLS (and even UDP) through its own proxy or
/// tunnel, restrict the interfaces candidates are gathered on, or inject loss and delay in tests. [#system(ThreadFactory)]
/// is the stack backed by the JDK: `DatagramChannel`, `SocketChannel` and an `SSLEngine` for TLS.
///
/// {@snippet lang = java :
/// var stack = NetworkStack.system(Thread.ofVirtual().name("parley-net-", 0).factory());
/// var agent = IceAgent.builder()
///         .networkStack(stack)
///         .build();
/// }
///
/// @implSpec Implementations are safe for use by several threads at once. Every method that touches the network may
/// block the calling thread; the returned endpoints, connections and listeners follow the blocking contracts of
/// their types. An implementation that wraps the system stack delegates the methods it does not change.
public interface NetworkStack {
    /// Binds a UDP socket.
    ///
    /// @param local the local address and port to bind; port `0` picks an ephemeral port, `0.0.0.0` binds every IPv4
    ///              address, and `::` every address, of both families where the system has dual-stack sockets
    /// @return the bound endpoint
    /// @throws IOException if the socket cannot be bound
    DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException;

    /// Opens a TCP connection.
    ///
    /// @param remote  the peer; an unresolved address is resolved by the stack, which lets a proxying stack hand
    ///                the host name to the proxy
    /// @param timeout the longest time the connection may take
    /// @return the connected stream
    /// @throws IOException if the connection fails or times out
    StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException;

    /// Opens a TLS connection over TCP, as a `turns:` server needs.
    ///
    /// @param remote     the peer; an unresolved address is resolved by the stack
    /// @param serverName the host name the server certificate must match, sent as the server name indication
    /// @param timeout    the longest time the connection and the handshake may take together
    /// @return the connected stream, with the handshake complete
    /// @throws IOException if the connection or the handshake fails or times out
    /// @see StreamConnection#startTls(StreamConnection,SSLContext,String,Duration,ThreadFactory)
    StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout) throws IOException;

    /// Opens a listening TCP socket.
    ///
    /// @param local the local address and port to bind; port `0` picks an ephemeral port, `0.0.0.0` listens on every
    ///              IPv4 address, and `::` on every address, of both families where the system has dual-stack sockets
    /// @return the listener
    /// @throws IOException if the socket cannot be bound
    StreamListener listenTcp(InetSocketAddress local) throws IOException;

    /// Opens a TCP connection from a chosen local address and port, as the server-reflexive candidate of a passive
    /// ICE-TCP candidate needs: the binding request has to leave from the port the candidate listens on, so the
    /// mapping it reveals is the one peers connect to.
    ///
    /// When `local` names the port of a listener opened by [#listenTcp(InetSocketAddress,boolean)] with `shared`
    /// set, the connection shares that port with the listener, which keeps accepting connections.
    ///
    /// @implSpec The default implementation throws [UnsupportedOperationException]. A stack that cannot choose the
    /// local end of a connection, such as one that tunnels connections through a proxy, keeps it, and Parley then
    /// gathers no server-reflexive candidate for passive ICE-TCP candidates.
    ///
    /// @param remote  the peer, resolved, of the same family as `local`
    /// @param timeout the longest time the connection may take
    /// @param local   the local address and port to bind; port `0` picks an ephemeral port
    /// @return the connected stream
    /// @throws IOException                   if the local address cannot be bound (a [java.net.BindException]
    ///                                       when the platform refuses to share the port), or the connection fails
    ///                                       or times out
    /// @throws UnsupportedOperationException if the stack cannot choose the local end of a connection
    /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
    default StreamConnection connectTcp(InetSocketAddress remote, Duration timeout, InetSocketAddress local)
            throws IOException {
        Objects.requireNonNull(remote, "remote cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        Objects.requireNonNull(local, "local cannot be null");
        throw new UnsupportedOperationException("this network stack cannot choose the local end of a connection");
    }

    /// Opens a TLS connection over TCP from a chosen local address and port, as a `stuns:` binding for a passive
    /// ICE-TCP candidate needs; see [#connectTcp(InetSocketAddress,Duration,InetSocketAddress)].
    ///
    /// @implSpec The default implementation throws [UnsupportedOperationException].
    ///
    /// @param remote     the peer, resolved, of the same family as `local`
    /// @param serverName the host name the server certificate must match, sent as the server name indication
    /// @param timeout    the longest time the connection and the handshake may take together
    /// @param local      the local address and port to bind
    /// @return the connected stream, with the handshake complete
    /// @throws IOException                   if the local address cannot be bound, or the connection or the
    ///                                       handshake fails or times out
    /// @throws UnsupportedOperationException if the stack cannot choose the local end of a connection
    /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
    /// @spec https://www.rfc-editor.org/rfc/rfc7064.html RFC 7064: URI Scheme for the Session Traversal Utilities for NAT (STUN) Protocol
    default StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout,
                                        InetSocketAddress local) throws IOException {
        Objects.requireNonNull(remote, "remote cannot be null");
        Objects.requireNonNull(serverName, "serverName cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        Objects.requireNonNull(local, "local cannot be null");
        throw new UnsupportedOperationException("this network stack cannot choose the local end of a connection");
    }

    /// Opens a listening TCP socket whose port connections opened with
    /// [#connectTcp(InetSocketAddress,Duration,InetSocketAddress)] may share.
    ///
    /// @implSpec The default implementation calls [#listenTcp(InetSocketAddress)] and ignores `shared`.
    ///
    /// @param local  the local address and port to bind; port `0` picks an ephemeral port
    /// @param shared whether connections opened from the listener's address and port may bind it too
    /// @return the listener
    /// @throws IOException if the socket cannot be bound
    default StreamListener listenTcp(InetSocketAddress local, boolean shared) throws IOException {
        return listenTcp(local);
    }

    /// Binds a UDP socket to the port of a multicast group and joins the group, as the multicast DNS responder of
    /// mDNS ICE candidates needs (`224.0.0.251:5353` and `[ff02::fb]:5353`).
    ///
    /// The socket shares its port with other sockets on the host (the system's own mDNS responder listens on 5353
    /// too), joins the group on every interface that is up, supports multicast and has an address of the group's
    /// family, and sends multicast datagrams with a time to
    /// live (hop limit) of 255, as RFC 6762 section 11 requires. A datagram sent to the group reaches every member,
    /// this socket's own host included.
    ///
    /// An application that routes everything through its own transport overrides this method to carry or refuse
    /// link-local multicast; refusing it with an [IOException] withholds mDNS host candidates, which the ICE agent
    /// reports as a candidate error.
    ///
    /// @implSpec The default implementation opens the socket with the JDK, as [#system(ThreadFactory)] does.
    ///
    /// @param group the multicast group and port, IPv4 or IPv6
    /// @return the bound endpoint, which receives the datagrams sent to the group and to its own address
    /// @throws IOException              if the port cannot be bound or no interface can join the group
    /// @throws IllegalArgumentException if `group` is not a multicast address
    /// @spec https://www.rfc-editor.org/rfc/rfc6762.html RFC 6762: Multicast DNS
    default DatagramEndpoint bindMulticast(InetSocketAddress group) throws IOException {
        Objects.requireNonNull(group, "group cannot be null");
        return SystemNetworkStack.bindMulticastGroup(group);
    }

    /// {@return the addresses of the local network interfaces that are up, the source of host candidates}
    ///
    /// @throws IOException if the interfaces cannot be enumerated
    List<NetworkInterfaceAddress> interfaceAddresses() throws IOException;

    /// {@return the factory of every thread Parley starts on behalf of this stack: socket readers, timers and event
    /// dispatchers}
    ThreadFactory threadFactory();

    /// Resolves a host name, as STUN and TURN server URIs and remote candidates need.
    ///
    /// @implSpec The default implementation calls [InetAddress#getAllByName(String)].
    ///
    /// @param hostName the host name or IP literal
    /// @return the addresses, never empty
    /// @throws IOException if the name cannot be resolved
    default List<InetAddress> resolve(String hostName) throws IOException {
        Objects.requireNonNull(hostName, "hostName cannot be null");
        var addresses = InetAddress.getAllByName(hostName);
        if (addresses.length == 0) {
            throw new UnknownHostException(hostName);
        }
        return List.of(addresses);
    }

    /// Resolves a host name within a timeout, as every lookup Parley makes on its own does: a STUN or TURN server
    /// name, and the unresolved peer of a connection this stack opens.
    ///
    /// The system resolver takes no timeout, and a host whose DNS servers do not answer can keep
    /// [#resolve(String)] waiting for many seconds. This method runs that lookup on a thread of
    /// [#threadFactory()] and waits for it at most `timeout`; a lookup that outlives the wait, or the interrupt of
    /// the waiting thread, is abandoned and its thread interrupted. An IP literal needs no lookup and is returned at
    /// once, whatever the timeout.
    ///
    /// @implSpec The default implementation returns an IP literal (IPv4, or IPv6 bracketed or not) without a thread
    /// and without calling [#resolve(String)], and runs [#resolve(String)] as described for any other name. A stack
    /// whose resolver takes a deadline of its own may override it, and must end the call within about `timeout`.
    ///
    /// @param hostName the host name or IP literal
    /// @param timeout  the longest time the lookup may take; a negative one is zero
    /// @return the addresses, never empty
    /// @throws java.net.SocketTimeoutException if the lookup does not end within `timeout`
    /// @throws java.io.InterruptedIOException  if the calling thread is interrupted while it waits; its interrupt
    ///                                         status is set again
    /// @throws IOException                     if the name cannot be resolved, or the thread factory refuses the
    ///                                         lookup thread
    default List<InetAddress> resolve(String hostName, Duration timeout) throws IOException {
        Objects.requireNonNull(hostName, "hostName cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        return BoundedResolution.resolve(this, hostName, timeout);
    }

    /// {@return this stack, binding every UDP socket and TCP listener asked for on port `0` to a free port of
    /// `range` instead of an ephemeral one}
    ///
    /// The host candidates, the passive ICE-TCP listeners and the sockets that reach TURN servers then all use ports a
    /// firewall can open ahead of time. A bind tries the ports of the range from a random one on, moving on only when
    /// the stack reports a port taken with a [java.net.BindException]; when every port is taken it fails with one.
    /// Outgoing TCP connections keep ephemeral source ports.
    ///
    /// The returned stack equals another this method returned for an equal stack and range.
    ///
    /// @implSpec The default implementation wraps this stack; it calls this stack's own methods for everything else.
    ///
    /// @param range the ports to bind in
    /// @see PortRange
    default NetworkStack withPortRange(PortRange range) {
        Objects.requireNonNull(range, "range cannot be null");
        return new PortRangeNetworkStack(this, range);
    }

    /// {@return the stack backed by the JDK, verifying TLS servers against the JDK's default trust store}
    ///
    /// Two stacks this method or [#system(ThreadFactory,SSLContext)] returns are equal when they share their thread
    /// factory and TLS context, so a [com.github.auties00.parley.peer.Configuration] rebuilt with a stack of the same
    /// factory passes the fixed-setting check of `setConfiguration`.
    ///
    /// @implNote This implementation shares the port of a [#listenTcp(InetSocketAddress,boolean)] listener with a
    /// connection bound to it by setting `SO_REUSEADDR` on both sockets, and `SO_REUSEPORT` where the JDK offers it.
    /// The platforms differ in what that allows. On Linux a port held by a listening socket can be bound again only
    /// through `SO_REUSEPORT`, and only by a socket of the same user. On macOS and the BSDs `SO_REUSEPORT` on both
    /// sockets is enough. On Windows the JDK binds every socket with `SO_EXCLUSIVEADDRUSE`, so no port is ever
    /// shared and the bound connect fails with a [java.net.BindException], unless the JVM runs with the
    /// `sun.net.useExclusiveBind` system property set to `false`, in which case `SO_REUSEADDR` on both sockets
    /// shares it. Where the port cannot be shared, the ICE agent gathers no server-reflexive candidate for its
    /// passive ICE-TCP candidates and keeps the rest.
    ///
    /// @param threadFactory the factory of every thread Parley starts, typically a virtual thread factory
    /// @throws IllegalStateException if the JDK has no default `SSLContext`
    static NetworkStack system(ThreadFactory threadFactory) {
        Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
        try {
            return new SystemNetworkStack(threadFactory, SSLContext.getDefault());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("no default SSLContext", exception);
        }
    }

    /// {@return the stack backed by the JDK, with TLS connections made through `context`}
    ///
    /// A `context` that trusts a private certificate authority or a self-signed certificate lets `turns:` reach a
    /// server the default trust store does not know.
    ///
    /// @param threadFactory the factory of every thread Parley starts
    /// @param context       the TLS context of [#connectTls(InetSocketAddress,String,Duration)]
    static NetworkStack system(ThreadFactory threadFactory, SSLContext context) {
        Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
        Objects.requireNonNull(context, "context cannot be null");
        return new SystemNetworkStack(threadFactory, context);
    }
}
