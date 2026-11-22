package com.github.auties00.parley.mdns;

import com.github.auties00.parley.net.DatagramEndpoint;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;

/// An [MdnsChannel] over a [DatagramEndpoint] of a [com.github.auties00.parley.net.NetworkStack].
///
/// @param endpoint the endpoint
/// @param group    the multicast group announcements and queries go to
record EndpointChannel(DatagramEndpoint endpoint, InetSocketAddress group) implements MdnsChannel {
    @Override
    public void send(ByteBuffer message, InetSocketAddress target) throws IOException {
        endpoint.send(message, target);
    }

    @Override
    public InetSocketAddress receive(ByteBuffer destination) throws IOException {
        return endpoint.receive(destination);
    }

    @Override
    public int localPort() {
        return endpoint.localAddress().getPort();
    }

    @Override
    public void close() {
        endpoint.close();
    }
}
