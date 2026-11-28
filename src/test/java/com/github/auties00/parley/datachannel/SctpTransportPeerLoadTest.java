package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// What a peer can make this side hold through ordinary use of many channels at once: one large message on each of
/// many channels, which with I-DATA interleaving used to fill the reassembly buffer with messages none of which could
/// complete, and channels with long labels and protocols, which this side keeps for each open channel. Both sides
/// run with the default configuration over an in-memory pipe.
@DisplayName("SCTP transport under many channels")
@Timeout(300)
class SctpTransportPeerLoadTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    private SctpTransport[] connectedPair(SctpConfig config) throws Exception {
        return connectedPair(config, LoopbackDatagramTransport.pair());
    }

    private SctpTransport[] connectedPair(SctpConfig config, LoopbackDatagramTransport[] pipe) throws Exception {
        var client = SctpTransport.overDatagrams(pipe[0], config);
        var server = SctpTransport.overDatagrams(pipe[1], config);
        opened.add(client);
        opened.add(server);
        var failure = new AtomicReference<Throwable>();
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, config.localPort(), config.maxMessageSize(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, config.localPort(), config.maxMessageSize(), TIMEOUT);
        serverThread.join();
        if (failure.get() != null) {
            throw new AssertionError("server failed to start", failure.get());
        }
        return new SctpTransport[]{client, server};
    }

    // The window is 5 MiB with the default 256 KiB a=max-message-size: 30 x 256 KiB and 200 x 64 KiB outgrow it,
    // which aborted the association with interleaving on
    @ParameterizedTest(name = "{0} x {1} bytes, interleaving {2}")
    @CsvSource({
            "20, 262144, true", "30, 262144, true", "40, 262144, true", "30, 262144, false",
            "200, 65536, true", "64, 16384, true", "64, 16384, false"
    })
    @DisplayName("delivers one message sent at once on each of many reliable channels and stays connected")
    void fanOut(int count, int size, boolean interleaving) throws Exception {
        var pair = connectedPair(SctpConfig.defaults().withMessageInterleaving(interleaving));
        var senders = new ArrayList<DataChannel>();
        var receivers = new ArrayList<DataChannel>();
        for (var index = 0; index < count; index++) {
            senders.add(pair[0].createDataChannel("c" + index, DataChannelInit.reliable()));
            receivers.add(pair[1].acceptDataChannel(TIMEOUT).orElseThrow());
        }
        var delivered = new AtomicInteger();
        var readers = new ArrayList<Thread>();
        for (var receiver : receivers) {
            readers.add(Thread.ofVirtual().start(() -> {
                try {
                    if (receiver.receive(TIMEOUT).orElseThrow().sizeBytes() == size) {
                        delivered.incrementAndGet();
                    }
                } catch (Exception _) {
                    // counted as not delivered
                }
            }));
        }
        for (var sender : senders) {
            sender.send(ByteBuffer.allocate(size));
        }
        for (var reader : readers) {
            reader.join();
        }
        assertEquals(count, delivered.get());
        assertEquals(SctpTransportState.CONNECTED, pair[0].state());
        assertEquals(SctpTransportState.CONNECTED, pair[1].state());
    }

    // A few lost packets make the sender enter Fast Recovery, and an outage of 1.5 s right after makes T3-rtx expire
    // before Fast Recovery ends. The expiry left Fast Recovery set, which held the congestion window at one packet, and
    // the chunks waiting for retransmission were sent smallest-fitting first, so the earliest one, which every ordered
    // message waits for, waited for the next expiry each time: the transfer and the close after it took more than 30 s.
    @Test
    @DisplayName("recovers from a loss and an outage on a loaded ordered channel and closes it within seconds")
    void outageDuringFastRecovery() throws Exception {
        com.github.auties00.parley.it.RealtimeTimer.assumeRealtime();
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connectedPair(SctpConfig.defaults(), pipe);
        var sender = pair[0].createDataChannel("bulk", DataChannelInit.reliable());
        var receiver = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        var messages = 6_000;
        var received = new AtomicInteger();
        var outOfOrder = new AtomicInteger();
        var reader = Thread.ofVirtual().start(() -> {
            try {
                for (var index = 0; index < messages; index++) {
                    var message = receiver.receive(TIMEOUT).orElseThrow();
                    var value = ((DataChannelMessage.Binary) message).value();
                    if (value.getInt(value.position()) != index) {
                        outOfOrder.incrementAndGet();
                    }
                    received.incrementAndGet();
                }
            } catch (Exception _) {
                // counted as not received
            }
        });
        pipe[0].setDelay(Duration.ofMillis(20));
        pipe[1].setDelay(Duration.ofMillis(20));
        pipe[0].setDatagramDrop(new LossThenOutage(2_000, 5, 2_200, Duration.ofMillis(1_500)));
        var start = System.nanoTime();
        for (var index = 0; index < messages; index++) {
            var payload = ByteBuffer.allocate(1024).putInt(0, index);
            assertTrue(sender.send(new DataChannelMessage.Binary(payload), TIMEOUT), "send buffer stayed full");
        }
        sender.close();
        assertTrue(sender.awaitClosed(TIMEOUT), "the loaded channel did not close in " + TIMEOUT + ", "
                + received.get() + " of " + messages + " messages received");
        reader.join();
        var elapsed = Duration.ofNanos(System.nanoTime() - start);
        assertEquals(messages, received.get());
        assertEquals(0, outOfOrder.get());
        assertTrue(elapsed.compareTo(Duration.ofSeconds(15)) < 0, "transfer and close took " + elapsed);
    }

    @Test
    @DisplayName("refuses channels whose labels and protocols would pass the metadata bound, and takes them again once channels close")
    void channelMetadataBound() throws Exception {
        var pair = connectedPair(SctpConfig.defaults());
        var hostile = pair[0];
        var victim = pair[1];
        var text = "x".repeat(30_000);
        var perChannel = 2L * text.length();
        var fit = (int) (SctpTransport.MAX_PEER_CHANNEL_METADATA / perChannel);
        var attempts = fit + 20;
        var accepted = new ArrayList<DataChannel>();
        for (var index = 0; index < attempts; index++) {
            hostile.createDataChannel(text, DataChannelInit.reliable().withProtocol(text));
        }
        DataChannel channel;
        while ((channel = victim.acceptDataChannel(Duration.ofSeconds(3)).orElse(null)) != null) {
            accepted.add(channel);
        }
        assertEquals(fit, accepted.size(), "channels kept past the bound");
        assertEquals(attempts - fit, victim.refusedChannels());
        assertEquals(SctpTransportState.CONNECTED, victim.state());

        var closed = accepted.removeFirst();
        closed.close();
        assertTrue(closed.awaitClosed(TIMEOUT));
        // The closed channel releases its share once its stream reset completes, just after it reports closed
        var reopened = false;
        for (var attempt = 0; attempt < 20 && !reopened; attempt++) {
            hostile.createDataChannel(text, DataChannelInit.reliable().withProtocol(text));
            reopened = victim.acceptDataChannel(Duration.ofMillis(500)).isPresent();
        }
        assertTrue(reopened, "a closed channel did not release its share");

        // Short labels are unaffected by the long ones the bound refused
        hostile.createDataChannel("short", DataChannelInit.reliable());
        assertEquals("short", victim.acceptDataChannel(TIMEOUT).orElseThrow().label());
    }

    /// Loses `lost` packets of new DATA from the `first`-th, which makes the sender enter Fast Recovery once the
    /// packets after them are acknowledged, then every datagram for `outage`, from the `outageAt`-th packet of new
    /// DATA on, so no acknowledgement comes back and T3-rtx expires while the sender is in Fast Recovery.
    private static final class LossThenOutage implements LoopbackDatagramTransport.DatagramDrop {
        private final int first;
        private final int lost;
        private final int outageAt;
        private final long outageNanos;
        private long outageStart = -1;
        private boolean seen;
        private int highest;
        private int newPackets;

        LossThenOutage(int first, int lost, int outageAt, Duration outage) {
            this.first = first;
            this.lost = lost;
            this.outageAt = outageAt;
            this.outageNanos = outage.toNanos();
        }

        @Override
        public synchronized boolean drop(long index, ByteBuffer datagram) {
            if (outageStart >= 0) {
                return System.nanoTime() - outageStart < outageNanos;
            }
            var tsn = firstDataTsn(datagram);
            if (tsn.isEmpty()) {
                return false;
            }
            var value = tsn.getAsInt();
            if (seen && value - highest <= 0) {
                return false;
            }
            seen = true;
            highest = value;
            newPackets++;
            if (newPackets == outageAt) {
                outageStart = System.nanoTime();
                return true;
            }
            return newPackets >= first && newPackets < first + lost;
        }

        // The TSN of the first DATA or I-DATA chunk of an SCTP packet (RFC 9260 section 3.3.1, RFC 8260 section 2.1)
        private static OptionalInt firstDataTsn(ByteBuffer packet) {
            var offset = packet.position() + 12;
            while (offset + 8 <= packet.limit()) {
                var type = packet.get(offset) & 0xFF;
                var length = packet.getShort(offset + 2) & 0xFFFF;
                if (length < 4) {
                    break;
                }
                if (type == 0 || type == 64) {
                    return OptionalInt.of(packet.getInt(offset + 4));
                }
                offset += (length + 3) & ~3;
            }
            return OptionalInt.empty();
        }
    }
}
