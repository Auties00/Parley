package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/// A data channel open between two SCTP associations, each over a real DTLS association, on an in-memory datagram
/// path that hands each datagram to the other end's receiver on the sending thread: the setup the DTLS data channel
/// benchmarks share.
///
/// @param clientDtls the DTLS client
/// @param serverDtls the DTLS server
/// @param client     the association over the DTLS client
/// @param server     the association over the DTLS server
/// @param local      the channel the client opened
/// @param remote     the channel the server accepted
record DtlsDataChannels(DtlsTransport clientDtls, DtlsTransport serverDtls, SctpTransport client,
                        SctpTransport server, DataChannel local, DataChannel remote) implements AutoCloseable {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// One end of the in-memory datagram path.
    private static final class Pipe implements DatagramTransport {
        private volatile Pipe peer;
        private volatile PacketReceiver receiver = (_, _) -> {
        };

        @Override
        public void send(ByteBuffer datagram) {
            peer.receiver.receive(datagram, System.nanoTime());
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
        }
    }

    /// {@return a reliable channel open between two associations over DTLS associations that allow only `version`}
    ///
    /// @param version the DTLS version both sides allow
    /// @throws Exception if a handshake fails
    static DtlsDataChannels connect(DtlsVersion version) throws Exception {
        var a = new Pipe();
        var b = new Pipe();
        a.peer = b;
        b.peer = a;
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var serverCertificate = DtlsCertificate.generateEcdsa();
        var clientDtls = DtlsTransport.over(a, DtlsConfig.of(clientCertificate).withVersions(Set.of(version)));
        var serverDtls = DtlsTransport.over(b, DtlsConfig.of(serverCertificate).withVersions(Set.of(version)));
        var failure = new AtomicReference<Throwable>();
        var serverHandshake = Thread.ofVirtual().start(() -> {
            try {
                serverDtls.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        clientDtls.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), TIMEOUT);
        serverHandshake.join();
        if (failure.get() != null) {
            throw new IllegalStateException(failure.get());
        }
        var client = SctpTransport.over(clientDtls, SctpConfig.defaults());
        var server = SctpTransport.over(serverDtls, SctpConfig.defaults());
        var serverStart = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, 0, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, 0, TIMEOUT);
        serverStart.join();
        if (failure.get() != null) {
            throw new IllegalStateException(failure.get());
        }
        var local = client.createDataChannel("bench", DataChannelInit.reliable());
        var remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        return new DtlsDataChannels(clientDtls, serverDtls, client, server, local, remote);
    }

    @Override
    public void close() {
        client.close();
        server.close();
        clientDtls.close();
        serverDtls.close();
    }
}
