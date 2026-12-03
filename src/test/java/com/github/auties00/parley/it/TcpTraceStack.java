package com.github.auties00.parley.it;

import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.net.StreamListener;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;

/// The system network stack recording what happens to the TCP connections passive ICE-TCP candidates accept: each
/// accept, the end of each read stream, and each close with the stack that closed it, so an ICE-TCP failure shows
/// which side ended a connection and why.
final class TcpTraceStack implements NetworkStack {
    private final NetworkStack system = NetworkStack.system(Thread.ofVirtual().factory());
    private final long start = System.nanoTime();
    private final List<String> events = new CopyOnWriteArrayList<>();

    /// {@return the recorded events, one per line}
    String trace() {
        return String.join("\n", events);
    }

    private void record(String event) {
        events.add(String.format("%6d ms %s", (System.nanoTime() - start) / 1_000_000, event));
    }

    @Override
    public StreamListener listenTcp(InetSocketAddress local) throws IOException {
        var listener = system.listenTcp(local);
        record("listen " + listener.localAddress());
        return new StreamListener() {
            @Override
            public InetSocketAddress localAddress() {
                return listener.localAddress();
            }

            @Override
            public StreamConnection accept() throws IOException {
                var connection = listener.accept();
                var name = connection.remoteAddress() + " -> " + connection.localAddress();
                record("accept " + name);
                return new StreamConnection() {
                    @Override
                    public InetSocketAddress localAddress() {
                        return connection.localAddress();
                    }

                    @Override
                    public InetSocketAddress remoteAddress() {
                        return connection.remoteAddress();
                    }

                    @Override
                    public int read(ByteBuffer destination) throws IOException {
                        try {
                            var read = connection.read(destination);
                            if (read < 0) {
                                record("end of stream from " + name);
                            }
                            return read;
                        } catch (IOException exception) {
                            record("read failed on " + name + ": " + exception);
                            throw exception;
                        }
                    }

                    @Override
                    public int write(ByteBuffer source) throws IOException {
                        return connection.write(source);
                    }

                    @Override
                    public boolean isOpen() {
                        return connection.isOpen();
                    }

                    @Override
                    public void close() throws IOException {
                        var stack = new StringWriter();
                        new Throwable("closed here").printStackTrace(new PrintWriter(stack));
                        record("close " + name + " " + stack.toString().lines().skip(1).limit(12).toList());
                        connection.close();
                    }
                };
            }

            @Override
            public void close() {
                record("close listener " + listener.localAddress());
                listener.close();
            }
        };
    }

    @Override
    public DatagramEndpoint bindUdp(InetSocketAddress local) throws IOException {
        return system.bindUdp(local);
    }

    @Override
    public StreamConnection connectTcp(InetSocketAddress remote, Duration timeout) throws IOException {
        return system.connectTcp(remote, timeout);
    }

    @Override
    public StreamConnection connectTls(InetSocketAddress remote, String serverName, Duration timeout)
            throws IOException {
        return system.connectTls(remote, serverName, timeout);
    }

    @Override
    public List<NetworkInterfaceAddress> interfaceAddresses() throws IOException {
        return system.interfaceAddresses();
    }

    @Override
    public ThreadFactory threadFactory() {
        return system.threadFactory();
    }

    @Override
    public List<InetAddress> resolve(String hostName) throws IOException {
        return system.resolve(hostName);
    }
}
