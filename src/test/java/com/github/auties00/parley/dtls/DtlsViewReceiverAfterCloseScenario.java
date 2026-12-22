package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/// The scenarios of [DtlsViewReceiverStartedAfterCloseTest], run inside the class loader that holds the instrumented
/// `DtlsConnection`.
public final class DtlsViewReceiverAfterCloseScenario {
    private DtlsViewReceiverAfterCloseScenario() {
    }

    /// One end of an in-memory path that hands each datagram to the other end's receiver on the sending thread.
    private static final class Pipe implements DatagramTransport {
        private volatile Pipe peer;
        private volatile PacketReceiver receiver = (_, _) -> {
        };

        @Override
        public void send(ByteBuffer datagram) {
            var target = peer;
            if (target != null) {
                target.receiver.receive(datagram, System.nanoTime());
            }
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

    /// Delivers `packet` through `lower` on a thread of its own, paused right before the view's receiver call, closes
    /// `view` meanwhile, then lets the delivery go on.
    ///
    /// @return the receiver calls that started after the view's close() returned, or -1 when no delivery was paused
    private static int pauseCloseRelease(PacketReceiver lower, DatagramTransport view, byte[] packet)
            throws InterruptedException {
        var closeReturned = new AtomicBoolean();
        var callsAfterClose = new AtomicInteger();
        view.setReceiver((received, arrival) -> {
            if (closeReturned.get()) {
                callsAfterClose.incrementAndGet();
            }
        });
        DtlsViewReceiverPauseHook.reset();
        DtlsViewReceiverPauseHook.ARMED.set(true);
        var reader = Thread.ofVirtual().start(() -> lower.receive(ByteBuffer.wrap(packet), System.nanoTime()));
        if (!DtlsViewReceiverPauseHook.REACHED.await(10, TimeUnit.SECONDS)) {
            DtlsViewReceiverPauseHook.ARMED.set(false);
            return -1;
        }
        // a close that waits for the paused delivery may: the pause is released after two seconds either way
        var closer = Thread.ofVirtual().start(() -> {
            view.close();
            closeReturned.set(true);
        });
        closer.join(Duration.ofSeconds(2));
        DtlsViewReceiverPauseHook.RELEASE.countDown();
        closer.join(Duration.ofSeconds(10));
        reader.join(Duration.ofSeconds(10));
        return callsAfterClose.get();
    }

    /// {@return the RTP receiver calls of the media path that started after its close() returned, or -1}
    public static int mediaPath() throws Exception {
        var lower = new Pipe();
        try (var dtls = DtlsTransport.over(lower, DtlsConfig.of(DtlsCertificate.generateEcdsa()))) {
            // an RTP packet: first byte 128 to 191 goes to the media path, without any handshake
            var rtp = new byte[]{(byte) 0x80, 96, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7, 1, 2, 3, 4};
            return pauseCloseRelease(lower.receiver, dtls.mediaPath(), rtp);
        }
    }

    /// {@return the application data receiver calls that started after the view's close() returned, or -1}
    public static int applicationData() throws Exception {
        var a = new Pipe();
        var b = new Pipe();
        a.peer = b;
        b.peer = a;
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var serverCertificate = DtlsCertificate.generateEcdsa();
        var timeout = Duration.ofSeconds(20);
        // The pipe delivers each flight whole on the sending thread, so no retransmission is needed; one fired by a
        // slow host would deliver into the peer while this side holds its lock, as the peer's flight does the reverse
        var retransmit = timeout.multipliedBy(2);
        try (var client = DtlsTransport.over(a, DtlsConfig.of(clientCertificate)
                .withVersions(Set.of(DtlsVersion.DTLS_1_3)).withInitialRetransmit(retransmit));
             var server = DtlsTransport.over(b, DtlsConfig.of(serverCertificate)
                     .withVersions(Set.of(DtlsVersion.DTLS_1_3)).withInitialRetransmit(retransmit))) {
            var failure = new AtomicReference<Throwable>();
            var serverHandshake = Thread.ofVirtual().start(() -> {
                try {
                    server.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(), timeout);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            client.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), timeout);
            serverHandshake.join();
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            // captures one application data record without delivering it
            var lowerReceiver = b.receiver;
            var records = new ArrayList<byte[]>();
            b.receiver = (packet, _) -> {
                var copy = new byte[packet.remaining()];
                packet.duplicate().get(copy);
                records.add(copy);
            };
            client.applicationData().send(ByteBuffer.wrap(new byte[]{1, 2, 3, 4}));
            b.receiver = lowerReceiver;
            if (records.size() != 1) {
                throw new AssertionError("expected one record, got " + records.size());
            }
            return pauseCloseRelease(lowerReceiver, server.applicationData(), records.getFirst());
        }
    }
}
