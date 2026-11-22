package com.github.auties00.parley.ice;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The readers of an [IceAgent] call the receiver on their own thread, then read the socket again. A receiver that
/// restores its interrupt status (as code that catches an [InterruptedException] is told to) must not make that next
/// read fail: on UDP the failure cost a 50 ms pause after every datagram, on ICE-TCP the interrupted read closed the
/// connection.
@DisplayName("ICE readers and a receiver that leaves its interrupt status set")
@Timeout(60)
class UdpReceiverInterruptStatusThrottlesReaderTest {
    @ParameterizedTest
    @EnumSource(value = IceProtocol.class, names = {"UDP", "TCP"})
    @DisplayName("reads on at once after a receiver restored its interrupt status")
    void receiverInterruptStatus(IceProtocol protocol) throws Exception {
        Predicate<IceCandidate> only = candidate -> candidate.protocol() == protocol;
        try (var peers = new IceTestPeers(IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLING),
                IceTestPeers.loopbackBuilder().role(IceRole.CONTROLLED), only, only)) {
            var count = 100;
            var received = new CountDownLatch(count);
            peers.first.setReceiver((_, _) -> {
                received.countDown();
                Thread.currentThread().interrupt();
            });
            peers.gather();
            peers.awaitConnected(Duration.ofSeconds(15));
            var started = System.nanoTime();
            for (var index = 0; index < count; index++) {
                // the first byte 0x80 keeps the datagram out of the STUN range
                peers.second.send(ByteBuffer.wrap(new byte[]{(byte) 0x80, (byte) index, 0, 0}));
            }
            assertTrue(received.await(10, TimeUnit.SECONDS), "datagrams still undelivered: " + received.getCount());
            var millis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
            assertTrue(millis < 1000, "100 loopback datagrams took " + millis + " ms to reach the receiver");
        }
    }
}
