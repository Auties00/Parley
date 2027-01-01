package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.ArrayList;
import java.util.List;

/// A UDP path on the loopback interface between Parley and a program in another process: a socket for everything,
/// or a pair of sockets on consecutive ports, RTP on the even one and RTCP on the next (RFC 3550 section 11), for a
/// peer that does not multiplex them.
///
/// The peer's address is set, or learned from the first datagram that arrives (a server whose client is a program
/// that picks its own port). Datagrams are delivered on a reader thread per socket, never on the sender's thread. The
/// path keeps the DTLS datagrams Parley sends and the handshake messages of both sides, for the checks that read the
/// wire.
final class UdpPath implements DatagramTransport {
    private static final InetAddress LOOPBACK = InetAddress.getLoopbackAddress();

    private final DatagramSocket socket;
    private final DatagramSocket rtcpSocket;
    private final List<Thread> readers = new ArrayList<>();
    private volatile InetSocketAddress remote;
    private volatile InetSocketAddress remoteRtcp;
    private volatile PacketReceiver receiver;
    private volatile boolean closed;

    /// The epoch-0 handshake messages Parley sent over the path.
    private final DtlsFlights.Messages sentMessages = new DtlsFlights.Messages();

    /// The epoch-0 handshake messages the peer sent over the path.
    private final DtlsFlights.Messages receivedMessages = new DtlsFlights.Messages();

    /// Every DTLS datagram Parley sent, in order.
    private final List<byte[]> sentDtls = new java.util.concurrent.CopyOnWriteArrayList<>();

    private UdpPath(DatagramSocket socket, DatagramSocket rtcpSocket) {
        this.socket = socket;
        this.rtcpSocket = rtcpSocket;
        readers.add(Thread.ofVirtual().name("matrix-udp").start(() -> read(socket, false)));
        if (rtcpSocket != null) {
            readers.add(Thread.ofVirtual().name("matrix-udp-rtcp").start(() -> read(rtcpSocket, true)));
        }
    }

    /// {@return a path on one socket of a free port}
    static UdpPath open() throws SocketException {
        return new UdpPath(new DatagramSocket(new InetSocketAddress(LOOPBACK, 0)), null);
    }

    /// {@return a path on two sockets of free consecutive ports, the first even}
    static UdpPath openPair() throws SocketException {
        for (var attempt = 0; attempt < 100; attempt++) {
            var probe = new DatagramSocket(new InetSocketAddress(LOOPBACK, 0));
            var port = probe.getLocalPort();
            probe.close();
            if (port % 2 != 0 || port >= 65534) {
                continue;
            }
            try {
                var first = new DatagramSocket(new InetSocketAddress(LOOPBACK, port));
                try {
                    return new UdpPath(first, new DatagramSocket(new InetSocketAddress(LOOPBACK, port + 1)));
                } catch (SocketException taken) {
                    first.close();
                }
            } catch (SocketException taken) {
                // another process took the port meanwhile
            }
        }
        throw new SocketException("no pair of free consecutive ports");
    }

    /// {@return the port of the socket, the even one of a pair}
    int port() {
        return socket.getLocalPort();
    }

    /// Sends to the peer at `port`, and its RTCP to `port + 1` when this path is a pair.
    void connect(int port) {
        remote = new InetSocketAddress(LOOPBACK, port);
        remoteRtcp = new InetSocketAddress(LOOPBACK, port + 1);
    }

    /// Reads one socket until the path closes.
    private void read(DatagramSocket from, boolean rtcp) {
        var buffer = new byte[65536];
        while (!closed) {
            var packet = new DatagramPacket(buffer, buffer.length);
            try {
                from.receive(packet);
            } catch (IOException exception) {
                return;
            }
            if (remote == null && !rtcp) {
                remote = (InetSocketAddress) packet.getSocketAddress();
            }
            var copy = new byte[packet.getLength()];
            System.arraycopy(buffer, packet.getOffset(), copy, 0, copy.length);
            if (MatrixLink.isDtls(copy)) {
                receivedMessages.observe(copy);
            }
            var current = receiver;
            if (current != null) {
                current.receive(ByteBuffer.wrap(copy), System.nanoTime());
            }
        }
    }

    @Override
    public void send(ByteBuffer datagram) throws IOException {
        if (closed) {
            throw new ClosedChannelException();
        }
        var target = remote;
        if (target == null) {
            throw new IOException("the peer's address is not known yet");
        }
        var bytes = MatrixPackets.bytes(datagram);
        if (MatrixLink.isDtls(bytes)) {
            sentMessages.observe(bytes);
            sentDtls.add(bytes.clone());
        }
        // RFC 5761 section 4: a second octet of 192 to 223 is RTCP
        var rtcp = rtcpSocket != null && bytes.length > 1 && (bytes[1] & 0xFF) >= 192 && (bytes[1] & 0xFF) <= 223;
        if (rtcp) {
            rtcpSocket.send(new DatagramPacket(bytes, bytes.length, remoteRtcp));
        } else {
            socket.send(new DatagramPacket(bytes, bytes.length, target));
        }
    }

    /// {@return the epoch-0 handshake messages Parley sent over the path}
    DtlsFlights.Messages sentMessages() {
        return sentMessages;
    }

    /// {@return the epoch-0 handshake messages the peer sent over the path}
    DtlsFlights.Messages receivedMessages() {
        return receivedMessages;
    }

    /// {@return every DTLS datagram Parley sent, in order}
    List<byte[]> sentDtls() {
        return List.copyOf(sentDtls);
    }

    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver = receiver;
    }

    @Override
    public int maxDatagramSize() {
        return 1200;
    }

    @Override
    public void close() {
        closed = true;
        socket.close();
        if (rtcpSocket != null) {
            rtcpSocket.close();
        }
        for (var reader : readers) {
            try {
                reader.join(2000);
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }
}
