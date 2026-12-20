package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/// Drives a client and a server handshake of this library message by message, without the record layer, so a test
/// can rewrite one handshake message on its way: the client's first hello is already answered by the server.
final class HandshakeDriver {
    final DtlsConnection clientConnection;

    final DtlsConnection serverConnection;

    final ClientHandshake client;

    final ServerHandshake server;

    HandshakeDriver(DtlsCertificate clientCertificate, DtlsCertificate serverCertificate, Set<DtlsVersion> versions)
            throws Exception {
        clientConnection = new DtlsConnection(new Sink(), DtlsConfig.of(clientCertificate).withVersions(versions));
        serverConnection = new DtlsConnection(new Sink(), DtlsConfig.of(serverCertificate).withVersions(versions)
                .withCookieExchange(false));
        client = new ClientHandshake(clientConnection, DtlsCertificateVerifier.fingerprints(serverCertificate.fingerprints()), true);
        server = new ServerHandshake(serverConnection, DtlsCertificateVerifier.fingerprints(clientCertificate.fingerprints()), true);
        client.start();
        for (var item : flight(clientConnection)) {
            server.onMessage(item.message(), item.epoch());
        }
    }

    /// {@return the handshake messages of the flight a connection sent last}
    @SuppressWarnings("unchecked")
    static List<Outgoing.Message> flight(DtlsConnection connection) throws Exception {
        Field field = DtlsConnection.class.getDeclaredField("flight");
        field.setAccessible(true);
        var flight = field.get(connection);
        Field items = flight.getClass().getDeclaredField("items");
        items.setAccessible(true);
        var messages = new ArrayList<Outgoing.Message>();
        for (var item : (List<Outgoing>) items.get(flight)) {
            if (item instanceof Outgoing.Message message) {
                messages.add(message);
            }
        }
        return messages;
    }

    /// A lower transport that discards what it is given.
    private static final class Sink implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) {
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }
}
