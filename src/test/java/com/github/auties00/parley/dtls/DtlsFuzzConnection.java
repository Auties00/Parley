package com.github.auties00.parley.dtls;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Lock;

/// Two Parley DTLS connections of one version that completed a handshake over a [MemoryLink], for the fuzz target of
/// the receive path of an established association: the records a peer may send once the handshake is over, alerts,
/// `ACK`s (RFC 9147 section 7), post-handshake messages (`KeyUpdate`, `NewSessionTicket`) and application data,
/// sealed under the peer's real write keys, and raw datagrams.
///
/// A datagram is handed to the victim below its lower transport, on the calling thread, so whatever its receive path
/// throws reaches the target; what the association does with it is read from its state and failure after.
final class DtlsFuzzConnection implements AutoCloseable {
    /// What a packet of the input is, by its first byte modulo the count.
    enum Kind {
        ALERT(RecordLayer.ALERT), HANDSHAKE(RecordLayer.HANDSHAKE), APPLICATION(RecordLayer.APPLICATION_DATA),
        ACK(RecordLayer.ACK), CHANGE_CIPHER_SPEC(RecordLayer.CHANGE_CIPHER_SPEC), RAW(-1);

        /// The content type of the record (RFC 5246 section 6.2.1, RFC 9147 section 7), or `-1` for a raw datagram.
        final int contentType;

        Kind(int contentType) {
            this.contentType = contentType;
        }
    }

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final Method RECEIVE;

    static {
        try {
            RECEIVE = DtlsConnection.class.getDeclaredMethod("onLowerPacket", ByteBuffer.class, long.class);
            RECEIVE.setAccessible(true);
        } catch (NoSuchMethodException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    private final MemoryLink link;
    final DtlsConnection client;
    final DtlsConnection server;
    final DtlsVersion version;

    private DtlsFuzzConnection(MemoryLink link, DtlsConnection client, DtlsConnection server, DtlsVersion version) {
        this.link = link;
        this.client = client;
        this.server = server;
        this.version = version;
    }

    /// {@return two connections of `version` that completed a handshake, with the fixed identities of
    /// [DtlsFuzzHandshake]}
    static DtlsFuzzConnection establish(DtlsVersion version) throws Exception {
        var link = new MemoryLink();
        var client = (DtlsConnection) DtlsTransport.over(link.left, DtlsConfig.of(DtlsFuzzHandshake.CLIENT_CERTIFICATE)
                .withVersions(Set.of(version)));
        var server = (DtlsConnection) DtlsTransport.over(link.right,
                DtlsConfig.of(DtlsFuzzHandshake.SERVER_CERTIFICATE).withVersions(Set.of(version)));
        var serverFailure = new AtomicReference<Throwable>();
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.handshakeWithoutSrtp(DtlsRole.SERVER,
                        DtlsCertificateVerifier.fingerprints(DtlsFuzzHandshake.CLIENT_CERTIFICATE.fingerprints()),
                        TIMEOUT);
            } catch (Throwable throwable) {
                serverFailure.set(throwable);
            }
        });
        try {
            client.handshakeWithoutSrtp(DtlsRole.CLIENT,
                    DtlsCertificateVerifier.fingerprints(DtlsFuzzHandshake.SERVER_CERTIFICATE.fingerprints()), TIMEOUT);
            serverThread.join();
        } catch (Exception exception) {
            client.close();
            server.close();
            link.close();
            throw exception;
        }
        if (serverFailure.get() != null) {
            client.close();
            server.close();
            link.close();
            throw new AssertionError("the genuine handshake failed", serverFailure.get());
        }
        return new DtlsFuzzConnection(link, client, server, version);
    }

    /// {@return the datagram the packet `packet` of the input stands for, sent by `peer`: a record of the packet's
    /// kind holding the rest as its plaintext, sealed under the peer's newest write epoch, or the rest as it is}
    byte[] datagram(DtlsConnection peer, byte[] packet) throws Exception {
        if (packet.length == 0) {
            return packet;
        }
        var kind = Kind.values()[(packet[0] & 0xFF) % Kind.values().length];
        var plaintext = Arrays.copyOfRange(packet, 1, packet.length);
        if (kind == Kind.RAW) {
            return plaintext;
        }
        var lock = (Lock) LyingPeer.field(DtlsConnection.class, "lock").get(peer);
        lock.lock();
        try {
            var records = peer.records();
            var epoch = 0L;
            for (var candidate = 1L; candidate < 64; candidate++) {
                if (records.hasWriteEpoch(candidate)) {
                    epoch = candidate;
                }
            }
            return records.encode(kind.contentType, epoch, plaintext, 0xFEFD).bytes();
        } finally {
            lock.unlock();
        }
    }

    /// Hands `datagram` to `victim` as its lower transport would, on this thread.
    ///
    /// @throws RuntimeException or [Error] whatever the receive path throws, which is a finding
    static void receive(DtlsConnection victim, byte[] datagram) throws Exception {
        try {
            RECEIVE.invoke(victim, ByteBuffer.wrap(datagram), System.nanoTime());
        } catch (InvocationTargetException exception) {
            var cause = exception.getCause();
            if (cause instanceof Exception checked) {
                throw checked;
            }
            throw (Error) cause;
        }
    }

    @Override
    public void close() {
        client.close();
        server.close();
        link.close();
    }
}
