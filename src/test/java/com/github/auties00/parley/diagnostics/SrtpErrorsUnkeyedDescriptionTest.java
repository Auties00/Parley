package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The `parley.SrtpErrors` event describes its `unkeyedPackets` field, in the metadata JMC and `jfr print` show, as
/// `RtpTransportStatistics#unkeyedPackets()` counts it: a keyed transport whose peer key reached its SDES lifetime
/// reports unkeyed packets, so the description must not limit them to packets received before keying.
@DisplayName("parley.SrtpErrors and its unkeyed packets")
@Timeout(60)
class SrtpErrorsUnkeyedDescriptionTest {
    private static final class Path implements DatagramTransport {
        final List<byte[]> sent = new ArrayList<>();
        PacketReceiver receiver;

        @Override
        public void send(ByteBuffer datagram) {
            var copy = new byte[datagram.remaining()];
            datagram.duplicate().get(copy);
            sent.add(copy);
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

    private static SdesCrypto line(SrtpCryptoSuite suite, long seed, String lifetime) {
        var material = new byte[suite.masterKeyLength() + suite.masterSaltLength()];
        // seed: fixed key material
        new Random(seed).nextBytes(material);
        var line = new SdesCrypto(1, suite, material);
        return lifetime == null ? line : SdesCrypto.parse(line.value() + "|" + lifetime);
    }

    private static byte[] rtp(int sequence) {
        return ByteBuffer.allocate(32).put((byte) 0x80).put((byte) 96).putShort((short) sequence)
                .putInt(sequence * 160).putInt(0x1234).array();
    }

    @Test
    @DisplayName("describes unkeyed packets so that it covers those a keyed transport refuses")
    void keyedTransportReportsUnkeyed() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var senderPath = new Path();
        var receiverPath = new Path();
        // the receiver takes at most 1 RTP packet under the peer's key, a lifetime of 2
        var sender = SrtpTransport.sdes(senderPath, line(suite, 1, null), line(suite, 2, null));
        var receiver = SrtpTransport.sdes(receiverPath, line(suite, 2, null), line(suite, 1, "2"));
        try (var capture = JfrCapture.of("parley.SrtpErrors")) {
            for (var sequence = 0; sequence < 5; sequence++) {
                sender.sendRtp(ByteBuffer.wrap(rtp(sequence)));
            }
            assertTrue(receiver.isKeyed(), "the receiving transport is keyed");
            for (var packet : senderPath.sent) {
                receiverPath.receiver.receive(ByteBuffer.wrap(packet), System.nanoTime());
            }
            assertTrue(receiver.statistics().unkeyedPackets() > 0);
            var event = capture.await("parley.SrtpErrors", recorded -> recorded.getLong("unkeyedPackets") > 0);
            var description = event.getEventType().getField("unkeyedPackets").getDescription();
            assertFalse(description != null && description.contains("before the transport had keys"),
                    "a keyed transport reported " + event.getLong("unkeyedPackets") + " unkeyed packets, described as: "
                            + description);
        } finally {
            sender.close();
            receiver.close();
        }
    }
}
