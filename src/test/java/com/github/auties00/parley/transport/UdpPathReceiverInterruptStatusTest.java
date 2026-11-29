package com.github.auties00.parley.transport;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A UDP-mode [MediaTransport] calls its receivers on the reader thread of its `UdpPath`, and the `PacketReceiver`
/// contract promises that a receiver never stops the reading thread. A receiver that restores its thread's interrupt
/// status, as code that catches an [InterruptedException] (a `put` into a bounded queue) is told to, leaves the status
/// set on that thread: the system stack's next `receive` then throws `InterruptedIOException`, which the path takes
/// for a dead socket, so it closes the socket and the transport fails with `PathFailed`; every later packet is lost.
/// The ICE agent's reader, the event loops and the listener threads all clear such a status and go on.
@DisplayName("UdpPath and a receiver that leaves its interrupt status set")
@Timeout(60)
class UdpPathReceiverInterruptStatusTest {
    private static final InetSocketAddress LOOPBACK = new InetSocketAddress(InetAddress.getLoopbackAddress(), 0);

    @Test
    @DisplayName("keeps reading, and keeps the transport up, after a receiver restored its interrupt status")
    void receiverInterruptStatus() throws Exception {
        var events = new LinkedBlockingQueue<MediaTransportEvent>();
        var received = new LinkedBlockingQueue<Integer>();
        try (var peer = DatagramChannel.open().bind(LOOPBACK);
             var transport = MediaTransport.builder()
                     .eventListener(events::add)
                     .rtpReceiver((packet, _) -> {
                         received.add(packet.getShort(packet.position() + 2) & 0xFFFF);
                         // a receiver that caught an InterruptedException restores the status, as it should
                         Thread.currentThread().interrupt();
                     })
                     .buildUdp(LOOPBACK)) {
            var peerAddress = (InetSocketAddress) peer.getLocalAddress();
            transport.establishPlain(peerAddress);
            var local = transport.localAddress().orElseThrow();
            for (var sequence = 1; sequence <= 3; sequence++) {
                peer.send(ByteBuffer.wrap(SrtpTransportTest.rtp(0x1234, sequence, 20)), local);
                assertEquals(sequence, received.poll(5, TimeUnit.SECONDS), "packet " + sequence + " delivered");
            }
            Thread.sleep(200);
            assertTrue(events.stream().noneMatch(MediaTransportEvent.Failed.class::isInstance),
                    "the transport failed: " + events);
            assertNotNull(transport.rtp().orElseThrow());
        }
    }
}
