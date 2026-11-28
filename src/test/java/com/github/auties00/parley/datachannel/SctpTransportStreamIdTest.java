package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Stream id allocation for in-band channels: lowest free id of this side's parity, freed ids reused, and a cost
/// that stays linear in the number of channels, whether they are created before the association (the ids then wait
/// with the pending channels and are reassigned when the role is learned) or on a connected transport.
@DisplayName("Data channel stream id allocation")
class SctpTransportStreamIdTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// Enough channels that a scan of the pending channels for every candidate id (cubic in their number, about
    /// 26 s for 2000) cannot finish within the test's timeout, while the indexed allocation takes milliseconds.
    private static final int MANY = 4000;

    /// How many channels [#manyConnected()] opens before it waits for the server to take them: with the 100 pending
    /// ones, below [SctpTransport#MAX_PENDING_INCOMING_CHANNELS].
    private static final int BATCH = 100;

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    /// {@return a transport over a lower layer that drops every datagram, so it never connects}
    private SctpTransport unconnected() {
        var transport = SctpTransport.overDatagrams(new DatagramTransport() {
            @Override
            public void send(ByteBuffer datagram) {
            }

            @Override
            public void setReceiver(PacketReceiver receiver) {
            }

            @Override
            public int maxDatagramSize() {
                return 1200;
            }

            @Override
            public void close() {
            }
        }, SctpConfig.defaults());
        opened.add(transport);
        return transport;
    }

    private static List<DataChannel> create(SctpTransport transport, int count) throws Exception {
        var channels = new ArrayList<DataChannel>(count);
        for (var index = 0; index < count; index++) {
            channels.add(transport.createDataChannel("c" + index, DataChannelInit.reliable()));
        }
        return channels;
    }

    private static void assertIds(List<DataChannel> channels, int first) {
        for (var index = 0; index < channels.size(); index++) {
            assertEquals(first + 2 * index, channels.get(index).id().orElseThrow(), "channel " + index);
        }
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("gives thousands of channels created while the role is known but the transport is connecting their ids in linear time")
    void manyPendingWithRole() throws Exception {
        var transport = unconnected();
        transport.negotiate(DtlsRole.CLIENT);
        var started = System.nanoTime();
        var channels = create(transport, MANY);
        var elapsed = Duration.ofNanos(System.nanoTime() - started);
        assertIds(channels, 0);
        assertTrue(elapsed.compareTo(Duration.ofSeconds(5)) < 0, "creating " + MANY + " channels took " + elapsed);
    }

    @Test
    @Timeout(value = 30, unit = TimeUnit.SECONDS)
    @DisplayName("reassigns the ids of thousands of channels created before the role is known in linear time")
    void manyPendingThenRole() throws Exception {
        var transport = unconnected();
        var channels = create(transport, MANY);
        var started = System.nanoTime();
        transport.negotiate(DtlsRole.SERVER);
        var elapsed = Duration.ofNanos(System.nanoTime() - started);
        assertIds(channels, 1);
        assertTrue(elapsed.compareTo(Duration.ofSeconds(5)) < 0, "learning the role took " + elapsed);
        started = System.nanoTime();
        transport.negotiate(DtlsRole.CLIENT);
        elapsed = Duration.ofNanos(System.nanoTime() - started);
        assertIds(channels, 0);
        assertTrue(elapsed.compareTo(Duration.ofSeconds(5)) < 0, "changing the role took " + elapsed);
    }

    @Test
    @DisplayName("gives a pending channel the lowest free id, reusing the ids of channels closed before they opened")
    void pendingIdsReused() throws Exception {
        var transport = unconnected();
        transport.negotiate(DtlsRole.CLIENT);
        var channels = create(transport, 10);
        assertIds(channels, 0);
        channels.get(5).close();
        channels.get(2).close();
        assertEquals(4, transport.createDataChannel("a", DataChannelInit.reliable()).id().orElseThrow());
        assertEquals(10, transport.createDataChannel("b", DataChannelInit.reliable()).id().orElseThrow());
        assertEquals(20, transport.createDataChannel("c", DataChannelInit.reliable()).id().orElseThrow());
        var negotiated = transport.createDataChannel("n", DataChannelInit.reliable().withNegotiatedId(22));
        assertEquals(22, negotiated.id().orElseThrow());
        assertEquals(24, transport.createDataChannel("d", DataChannelInit.reliable()).id().orElseThrow());
    }

    @Test
    @DisplayName("keeps negotiated ids when the role changes and gives in-band channels the free ids of the new parity")
    void roleChangeKeepsNegotiated() throws Exception {
        var transport = unconnected();
        var negotiated = transport.createDataChannel("n", DataChannelInit.reliable().withNegotiatedId(1));
        var channels = create(transport, 3);
        transport.negotiate(DtlsRole.SERVER);
        assertEquals(1, negotiated.id().orElseThrow());
        assertEquals(List.of(3, 5, 7), channels.stream().map(channel -> channel.id().orElseThrow()).toList());
        transport.negotiate(DtlsRole.CLIENT);
        assertIds(channels, 0);
    }

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("opens thousands of channels on a connected transport with unique lowest ids and reuses freed ones")
    void manyConnected() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var client = SctpTransport.overDatagrams(pipe[0], SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(pipe[1], SctpConfig.defaults());
        opened.add(client);
        opened.add(server);
        var pending = create(client, 100);
        var failure = new AtomicReference<Throwable>();
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, SctpConfig.defaults().localPort(), SctpConfig.defaults().maxMessageSize(),
                        TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.start(DtlsRole.CLIENT, SctpConfig.defaults().localPort(), SctpConfig.defaults().maxMessageSize(),
                TIMEOUT);
        serverThread.join();
        assertEquals(null, failure.get());
        assertIds(pending, 0);
        var limit = client.maxChannels().orElseThrow();
        var count = Math.min(2000, limit / 2 - pending.size());
        // The server takes the channels as they open, and the client opens them in batches the server has taken
        // before the next one opens, so however the threads are scheduled none waits past the server's limit of
        // pending incoming channels (a refused one would never be accepted)
        var accepted = new AtomicReference<Integer>(0);
        var acceptor = Thread.ofVirtual().start(() -> {
            try {
                for (var index = 0; index < pending.size() + count; index++) {
                    if (server.acceptDataChannel(TIMEOUT).isEmpty()) {
                        return;
                    }
                    accepted.set(index + 1);
                }
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        var connected = new ArrayList<DataChannel>(count);
        while (connected.size() < count) {
            connected.addAll(create(client, Math.min(BATCH, count - connected.size())));
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (accepted.get() < pending.size() + connected.size() && failure.get() == null
                    && acceptor.isAlive() && System.nanoTime() < deadline) {
                Thread.sleep(1);
            }
        }
        assertIds(connected, 2 * pending.size());
        var ids = new HashSet<Integer>();
        pending.forEach(channel -> ids.add(channel.id().orElseThrow()));
        connected.forEach(channel -> ids.add(channel.id().orElseThrow()));
        assertEquals(pending.size() + count, ids.size());
        acceptor.join();
        assertEquals(null, failure.get());
        assertEquals(pending.size() + count, accepted.get(), "the server did not accept every channel");
        var freed = pending.get(7);
        freed.close();
        assertTrue(freed.awaitClosed(TIMEOUT), "the closed channel's stream was not reset");
        // The id comes back once the peer has reset its side too, which closed the channel
        assertEquals(14, client.createDataChannel("again", DataChannelInit.reliable()).id().orElseThrow());
    }
}
