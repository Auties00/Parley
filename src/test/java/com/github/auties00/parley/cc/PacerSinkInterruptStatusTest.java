package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A sink may leave its interrupt status set on the pacer thread (a send path that caught an [InterruptedException]
/// restores it); the pacer must go on sending the packets scheduled after it.
@DisplayName("Pacer and a sink that leaves its interrupt status set")
@Timeout(60)
class PacerSinkInterruptStatusTest {
    @Test
    @DisplayName("keeps sending scheduled packets after a sink restored its interrupt status")
    void sinkInterruptStatus() throws Exception {
        var failures = new LinkedBlockingQueue<Throwable>();
        var controller = CongestionController.gcc(CongestionConfig.defaults().withFailureListener(failures::add));
        var sent = new LinkedBlockingQueue<Integer>();
        OutgoingPacketScheduler.PacketSink sink = packet -> {
            sent.add(packet.getShort(packet.position() + 2) & 0xFFFF);
            // a send path that caught an InterruptedException restores the status, as it should
            Thread.currentThread().interrupt();
        };
        try {
            for (var sequence = 1; sequence <= 3; sequence++) {
                var packet = ByteBuffer.allocate(1200).put(0, (byte) 0x80).put(1, (byte) 96)
                        .putShort(2, (short) sequence).putInt(8, 0x1234).limit(200);
                controller.pacer().schedule(packet, OutgoingPacketScheduler.Priority.VIDEO, 0x1234, sink);
                assertEquals(sequence, sent.poll(5, TimeUnit.SECONDS), "packet " + sequence + " sent; failures: "
                        + failures);
            }
        } finally {
            controller.close();
        }
    }
}
