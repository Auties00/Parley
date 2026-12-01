package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32C;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The counters of the association behind [PeerSctpTransport], which a peer connection user reaches through
/// [PeerConnection#sctp()]: the view reads them from the association it currently follows.
@DisplayName("PeerSctpTransport counters")
@Timeout(30)
class PeerSctpTransportCountersTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// One end of an in-memory datagram pipe: what one end sends, the other end's receiver gets on the sending
    /// thread.
    private static final class Pipe implements DatagramTransport {
        private final AtomicReference<PacketReceiver> receiver = new AtomicReference<>((_, _) -> { });
        private volatile Pipe peer;

        static Pipe[] pair() {
            var a = new Pipe();
            var b = new Pipe();
            a.peer = b;
            b.peer = a;
            return new Pipe[]{a, b};
        }

        /// Delivers `packet` to this end's receiver as if the peer had sent it.
        void inject(ByteBuffer packet) {
            receiver.get().receive(packet, System.nanoTime());
        }

        @Override
        public void send(ByteBuffer datagram) {
            var copy = ByteBuffer.allocate(datagram.remaining()).put(datagram).flip();
            peer.inject(copy);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver.set(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
            receiver.set((_, _) -> { });
        }
    }

    /// {@return an SCTP packet with verification tag 0 carrying a HEARTBEAT chunk, which RFC 9260 section 8.5.1
    /// allows only for a lone INIT, with a valid CRC-32C}
    private static ByteBuffer misaddressedHeartbeat() {
        var packet = ByteBuffer.allocate(20);
        packet.putShort((short) 5000).putShort((short) 5000).putInt(0).putInt(0);
        packet.put((byte) 4).put((byte) 0).putShort((short) 8);
        packet.putShort((short) 1).putShort((short) 4);
        var crc = new CRC32C();
        crc.update(packet.array(), 0, packet.capacity());
        packet.order(ByteOrder.LITTLE_ENDIAN).putInt(8, (int) crc.getValue());
        return packet.order(ByteOrder.BIG_ENDIAN).clear();
    }

    @Test
    @DisplayName("reports the association errors of the association it follows")
    void associationErrors() throws Exception {
        var pipe = Pipe.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        var unusedPipe = Pipe.pair();
        try (var agent = IceAgent.builder().build();
             var dtls = DtlsTransport.over(unusedPipe[0], DtlsConfig.of(DtlsCertificate.generateEcdsa()))) {
            var ice = new PeerIceTransportView(agent, Thread.ofVirtual().factory());
            var view = new PeerSctpTransportView(() -> Optional.of(client), () -> false,
                    new PeerDtlsTransportView(dtls, ice, Thread.ofVirtual().factory()),
                    new com.github.auties00.parley.event.EventSource<>(), Thread.ofVirtual().factory());
            var failure = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.start(DtlsRole.SERVER, 5000, TIMEOUT);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            client.start(DtlsRole.CLIENT, 5000, TIMEOUT);
            thread.join();
            assertEquals(null, failure.get());

            // A loaded handshake may already count an error (a late retransmission of a setup chunk), so the
            // misaddressed heartbeat is checked as an increase over what the view reports after the handshake
            var before = view.associationErrors();
            assertEquals(client.associationErrors(), before);
            assertEquals(0, view.refusedMessages());
            assertEquals(0, view.unclaimedMessagesDropped());
            pipe[0].inject(misaddressedHeartbeat());
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (view.associationErrors() == before && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(view.associationErrors() > before, "the view reports the association's error");
            assertEquals(client.associationErrors(), view.associationErrors());
            assertEquals(client.refusedMessages(), view.refusedMessages());
            assertEquals(client.unclaimedMessagesDropped(), view.unclaimedMessagesDropped());
        } finally {
            client.close();
            server.close();
        }
    }
}
