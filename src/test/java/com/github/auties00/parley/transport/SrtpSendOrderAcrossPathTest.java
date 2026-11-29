package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.ToIntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the send order the Threading sections of [SrtpTransport] and [RtpTransport] state when the path is slow:
/// the RTCP of a stream reaches the path in SRTCP index order, while an RTP packet is handed to the path after the
/// protection lock is released, so a second thread's packet is not held behind the first one's send.
@DisplayName("SRTP send order across a slow path")
@Timeout(60)
class SrtpSendOrderAcrossPathTest {
    private static final SrtpCryptoSuite SUITE = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;

    /// A path that blocks the first send until released and records a number read from each datagram it sends.
    private static final class SlowFirstPath implements DatagramTransport {
        final List<Integer> sent = new CopyOnWriteArrayList<>();
        final CountDownLatch firstEntered = new CountDownLatch(1);
        final CountDownLatch releaseFirst = new CountDownLatch(1);
        private final ToIntFunction<ByteBuffer> reader;
        private volatile boolean first = true;

        SlowFirstPath(ToIntFunction<ByteBuffer> reader) {
            this.reader = reader;
        }

        @Override
        public void send(ByteBuffer datagram) {
            var value = reader.applyAsInt(datagram);
            if (first) {
                first = false;
                firstEntered.countDown();
                try {
                    releaseFirst.await();
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                }
            }
            sent.add(value);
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

    private interface Send {
        void run() throws Exception;
    }

    private static Thread start(Send send) {
        return Thread.ofPlatform().start(() -> {
            try {
                send.run();
            } catch (Exception exception) {
                throw new RuntimeException(exception);
            }
        });
    }

    @Test
    @DisplayName("the RTCP of a stream reaches the path in SRTCP index order while the first send blocks")
    void rtcpKeepsIndexOrder() throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 7);
        // the SRTCP index is the 31 bits before the 80-bit tag
        var path = new SlowFirstPath(datagram -> datagram.getInt(datagram.limit() - 14) & 0x7FFFFFFF);
        var transport = SrtpTransport.sdes(path, keys.first(SUITE), keys.second(SUITE));
        try {
            var first = start(() -> transport.sendRtcp(ByteBuffer.wrap(SrtpTransportTest.senderReport(0x1234))));
            assertTrue(path.firstEntered.await(10, TimeUnit.SECONDS), "the first packet never reached the path");
            var second = start(() -> transport.sendRtcp(ByteBuffer.wrap(SrtpTransportTest.senderReport(0x1234))));
            second.join(500);
            path.releaseFirst.countDown();
            first.join(10_000);
            second.join(10_000);
            assertEquals(List.of(0, 1), path.sent, "the SRTCP indexes in the order they reached the path");
        } finally {
            path.releaseFirst.countDown();
            transport.close();
        }
    }

    @Test
    @DisplayName("an RTP packet of another thread is not held behind a send blocked in the path")
    void rtpIsSentOutsideTheLock() throws Exception {
        var keys = SrtpTransportTest.Keys.of(SUITE, 7);
        var path = new SlowFirstPath(datagram -> datagram.getShort(datagram.position() + 2) & 0xFFFF);
        var transport = SrtpTransport.sdes(path, keys.first(SUITE), keys.second(SUITE));
        try {
            var first = start(() -> transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(0x1234, 1, 100))));
            assertTrue(path.firstEntered.await(10, TimeUnit.SECONDS), "the first packet never reached the path");
            var second = start(() -> transport.sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(0x1234, 2, 100))));
            second.join(10_000);
            assertEquals(List.of(2), path.sent, "the packets that reached the path while the first send blocked");
            path.releaseFirst.countDown();
            first.join(10_000);
            assertEquals(List.of(2, 1), path.sent, "the order the stream's packets reached the path");
        } finally {
            path.releaseFirst.countDown();
            transport.close();
        }
    }
}
