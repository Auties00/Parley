package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// The receiver of an [IceAgent] is called on the thread that read the datagram, and the `PacketReceiver` contract
/// promises that a receiver never stops that thread. Over ICE-TCP that thread is the link's reader, which reads the
/// connection's blocking `SocketChannel`: a receiver that restores its interrupt status (as code that catches an
/// [InterruptedException] is told to) leaves it set, and the next `read` on the interruptible channel closes the
/// connection with `ClosedByInterruptException`. The pair loses its link and every later datagram is lost. The agent's
/// UDP reader clears such a status and keeps reading.
@DisplayName("ICE-TCP link and a receiver that leaves its interrupt status set")
@Timeout(60)
class TcpReceiverInterruptStatusClosesLinkTest {
    @Test
    @DisplayName("keeps the ICE-TCP connection, and delivers every datagram, after a receiver restored its interrupt status")
    void receiverInterruptStatus() throws Exception {
        Predicate<IceCandidate> tcpOnly = candidate -> candidate.protocol() == IceProtocol.TCP;
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING),
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED), tcpOnly, tcpOnly)) {
            var received = new LinkedBlockingQueue<Integer>();
            peers.first.setReceiver((packet, _) -> {
                received.add(packet.get(packet.position()) & 0xFF);
                // a receiver that caught an InterruptedException restores the status, as it should
                Thread.currentThread().interrupt();
            });
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(15));
            assertEquals(IceProtocol.TCP, peers.first.selectedPair().orElseThrow().local().protocol());
            for (var value = 1; value <= 3; value++) {
                // the first byte 0x80 keeps the datagram out of the STUN range
                peers.second.send(ByteBuffer.wrap(new byte[]{(byte) (0x80 | value), 0, 0, 0}));
                assertEquals(0x80 | value, received.poll(5, TimeUnit.SECONDS), "datagram " + value + " delivered");
            }
        }
    }
}
