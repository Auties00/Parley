package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.zip.CRC32C;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Stream resets against a peer that defers them, opens more channels than this side takes or closes many at once,
/// and a thread factory that refuses threads: what each costs this side in threads, and that every channel still
/// reaches its end. The peer's misbehaviour is made by rewriting its packets on the in-memory pipe.
@DisplayName("SCTP transport stream resets under pressure")
@Timeout(120)
class SctpTransportResetBoundsTest {
    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    private final List<SctpTransport> opened = new ArrayList<>();

    @AfterEach
    void closeAll() {
        opened.forEach(SctpTransport::close);
    }

    /// A thread factory that counts the threads of its own that run at once, and can be told to refuse threads.
    private static final class CountingFactory implements ThreadFactory {
        private final ThreadFactory delegate = Thread.ofVirtual().factory();
        private final AtomicInteger running = new AtomicInteger();
        private final AtomicInteger peak = new AtomicInteger();
        private final AtomicBoolean refuse = new AtomicBoolean();

        @Override
        public Thread newThread(Runnable task) {
            if (refuse.get()) {
                return null;
            }
            return delegate.newThread(() -> {
                peak.accumulateAndGet(running.incrementAndGet(), Math::max);
                try {
                    task.run();
                } finally {
                    running.decrementAndGet();
                }
            });
        }

        /// Starts counting the peak again from the threads running now.
        void resetPeak() {
            peak.set(running.get());
        }
    }

    /// The peer's side of the pipe: it can answer every stream reset request "In progress" (RFC 6525 result 6), and it
    /// refuses, as a DTLS record would, a datagram larger than the path allows.
    private static final class PeerPath implements DatagramTransport {
        private final DatagramTransport delegate;
        private final AtomicInteger largest = new AtomicInteger();
        private final AtomicInteger deferredAnswers = new AtomicInteger();
        private volatile boolean deferResets;

        PeerPath(DatagramTransport delegate) {
            this.delegate = delegate;
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            largest.accumulateAndGet(datagram.remaining(), Math::max);
            if (datagram.remaining() > delegate.maxDatagramSize()) {
                throw new IllegalArgumentException("a datagram of " + datagram.remaining() + " bytes exceeds the path");
            }
            var deferred = deferResets ? answerInProgress(datagram) : null;
            if (deferred != null) {
                deferredAnswers.incrementAndGet();
            }
            delegate.send(deferred != null ? deferred : datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            delegate.setReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return delegate.maxDatagramSize();
        }

        @Override
        public void close() {
            delegate.close();
        }
    }

    /// {@return the packet with the result of every Re-configuration Response parameter (type 16) of its RE-CONFIG
    /// chunks (type 130) set to In progress, and its CRC32C recomputed unless it was zero, or `null` if it carries no
    /// such parameter}
    private static ByteBuffer answerInProgress(ByteBuffer datagram) {
        var bytes = new byte[datagram.remaining()];
        datagram.get(datagram.position(), bytes);
        var changed = false;
        var offset = 12;
        while (offset + 4 <= bytes.length) {
            var type = bytes[offset] & 0xFF;
            var length = ((bytes[offset + 2] & 0xFF) << 8) | (bytes[offset + 3] & 0xFF);
            if (length < 4) {
                break;
            }
            if (type == 130) {
                var parameter = offset + 4;
                while (parameter + 12 <= offset + length) {
                    var parameterType = ((bytes[parameter] & 0xFF) << 8) | (bytes[parameter + 1] & 0xFF);
                    var parameterLength = ((bytes[parameter + 2] & 0xFF) << 8) | (bytes[parameter + 3] & 0xFF);
                    if (parameterLength < 4) {
                        break;
                    }
                    if (parameterType == 16) {
                        ByteBuffer.wrap(bytes, parameter + 8, 4).putInt(6);
                        changed = true;
                    }
                    parameter += (parameterLength + 3) & ~3;
                }
            }
            offset += (length + 3) & ~3;
        }
        if (!changed) {
            return null;
        }
        if (ByteBuffer.wrap(bytes, 8, 4).getInt() != 0) {
            ByteBuffer.wrap(bytes, 8, 4).putInt(0);
            var crc = new CRC32C();
            crc.update(bytes, 0, bytes.length);
            ByteBuffer.wrap(bytes, 8, 4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) crc.getValue());
        }
        return ByteBuffer.wrap(bytes);
    }

    /// {@return a connected pair: this side over the first end of the pipe, the peer over `peerPath`}
    private SctpTransport[] connect(SctpConfig config, LoopbackDatagramTransport near, DatagramTransport peerPath)
            throws Exception {
        var local = SctpTransport.overDatagrams(near, config);
        var peer = SctpTransport.overDatagrams(peerPath, SctpConfig.defaults());
        opened.add(local);
        opened.add(peer);
        var failure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                peer.start(DtlsRole.SERVER, SctpConfig.DEFAULT_PORT, TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        local.start(DtlsRole.CLIENT, SctpConfig.DEFAULT_PORT, TIMEOUT);
        thread.join();
        if (failure.get() != null) {
            throw new AssertionError("the peer failed to start", failure.get());
        }
        return new SctpTransport[]{local, peer};
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    @Test
    @DisplayName("answers the resets of hundreds of channels a deferring peer closes with one thread, and closes them all")
    void deferredPeerResets() throws Exception {
        var factory = new CountingFactory();
        var pipe = LoopbackDatagramTransport.pair();
        var peerPath = new PeerPath(pipe[1]);
        var pair = connect(SctpConfig.defaults().withThreadFactory(factory), pipe[0], peerPath);
        var count = 300;
        var peerChannels = new ArrayList<DataChannel>();
        var accepted = new ArrayList<DataChannel>();
        for (var index = 0; index < count; index++) {
            peerChannels.add(pair[1].createDataChannel("c" + index, DataChannelInit.reliable()));
            accepted.add(pair[0].acceptDataChannel(TIMEOUT).orElseThrow());
        }
        peerPath.deferResets = true;
        factory.resetPeak();
        var baseline = factory.peak.get();
        peerChannels.forEach(DataChannel::close);
        // RFC 6525 has a deferred reset retried until the peer performs it, so the peer defers this side's resets
        // for a while, then performs them
        await(() -> peerPath.deferredAnswers.get() >= 3, "the peer to defer this side's resets");
        peerPath.deferResets = false;
        await(() -> accepted.stream().allMatch(channel -> channel.readyState() == DataChannelState.CLOSED),
                "every channel the peer closed to close here");
        assertTrue(factory.peak.get() <= baseline + 4, "resetting " + count + " streams ran "
                + (factory.peak.get() - baseline) + " threads at once besides the association's");
        // The association still carries data
        var local = pair[0].createDataChannel("after", DataChannelInit.reliable());
        local.send("still up");
        assertEquals(new DataChannelMessage.Text("still up"),
                pair[1].acceptDataChannel(TIMEOUT).orElseThrow().receive(TIMEOUT).orElseThrow());
    }

    @Test
    @DisplayName("refuses the channels a peer opens beyond the pending bound without a thread for each")
    void refusedOpens() throws Exception {
        var factory = new CountingFactory();
        var pipe = LoopbackDatagramTransport.pair();
        var peerPath = new PeerPath(pipe[1]);
        var pair = connect(SctpConfig.defaults().withThreadFactory(factory), pipe[0], peerPath);
        // Nothing is accepted on this side: the first channels fill the pending bound, the rest are refused
        var pending = new ArrayList<DataChannel>();
        for (var index = 0; index < SctpTransport.MAX_PENDING_INCOMING_CHANNELS; index++) {
            pending.add(pair[1].createDataChannel("pending" + index, DataChannelInit.reliable()));
        }
        await(() -> pending.stream().allMatch(channel -> channel.readyState() == DataChannelState.OPEN),
                "the pending channels to open");
        factory.resetPeak();
        var baseline = factory.peak.get();
        var refused = new ArrayList<DataChannel>();
        for (var index = 0; index < 200; index++) {
            refused.add(pair[1].createDataChannel("refused" + index, DataChannelInit.reliable()));
        }
        // The peer's association schedules its streams round robin, so its OPENs need not arrive in the order they
        // were created: which 200 of the 456 are refused depends on that order, so the closed ones are counted among
        // all
        var all = new ArrayList<DataChannel>(pending);
        all.addAll(refused);
        // The peer performs every reset, at once
        await(() -> all.stream().filter(channel -> channel.readyState() == DataChannelState.CLOSED).count()
                == refused.size(), "the peer to see every refused channel closed");
        assertEquals(refused.size(), pair[0].refusedChannels());
        assertTrue(factory.peak.get() <= baseline + 4, "refusing 200 channels ran "
                + (factory.peak.get() - baseline) + " threads at once besides the association's");
    }

    @Test
    @DisplayName("closes a thousand channels at once in stream resets that fit the path, and keeps the association")
    void closeManyAtOnce() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var peerPath = new PeerPath(pipe[1]);
        var pair = connect(SctpConfig.defaults(), pipe[0], peerPath);
        var count = 1000;
        var peerChannels = new ArrayList<DataChannel>();
        var accepted = new ArrayList<DataChannel>();
        for (var index = 0; index < count; index++) {
            peerChannels.add(pair[1].createDataChannel("c" + index, DataChannelInit.reliable()));
            accepted.add(pair[0].acceptDataChannel(TIMEOUT).orElseThrow());
        }
        // The peer resets the streams of all of them in requests of its own
        peerChannels.forEach(DataChannel::close);
        await(() -> peerChannels.stream().allMatch(channel -> channel.readyState() == DataChannelState.CLOSED),
                "every closed channel to close on the peer's side");
        await(() -> accepted.stream().allMatch(channel -> channel.readyState() == DataChannelState.CLOSED),
                "every closed channel to close on this side");
        assertTrue(peerPath.largest.get() <= pipe[1].maxDatagramSize(), "the peer sent a datagram of "
                + peerPath.largest.get() + " bytes over a path of " + pipe[1].maxDatagramSize());
        assertEquals(SctpTransportState.CONNECTED, pair[1].state());
        var local = pair[1].createDataChannel("after", DataChannelInit.reliable());
        local.send("still up");
        assertEquals(new DataChannelMessage.Text("still up"),
                pair[0].acceptDataChannel(TIMEOUT).orElseThrow().receive(TIMEOUT).orElseThrow());
    }

    @Test
    @DisplayName("closes a channel at once without throwing when the factory refuses its closing thread, and keeps the transport usable")
    void refusedClosingThread() throws Exception {
        var factory = new CountingFactory();
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connect(SctpConfig.defaults().withThreadFactory(factory), pipe[0], new PeerPath(pipe[1]));
        var channel = pair[0].createDataChannel("refused", DataChannelInit.reliable());
        pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        factory.refuse.set(true);
        // The channel is closed by the time the refusal is known, so close reports nothing the caller could act on
        channel.close();
        assertEquals(DataChannelState.CLOSED, channel.readyState());
        channel.close();
        factory.refuse.set(false);
        var next = pair[0].createDataChannel("next", DataChannelInit.reliable());
        next.send("works");
        assertEquals(new DataChannelMessage.Text("works"),
                pair[1].acceptDataChannel(TIMEOUT).orElseThrow().receive(TIMEOUT).orElseThrow());
    }

    @Test
    @DisplayName("reports a send after the peer closed the channel as a closed channel, as receive does")
    void sendAfterPeerClose() throws Exception {
        var pipe = LoopbackDatagramTransport.pair();
        var pair = connect(SctpConfig.defaults(), pipe[0], new PeerPath(pipe[1]));
        var local = pair[0].createDataChannel("chat", DataChannelInit.reliable());
        var remote = pair[1].acceptDataChannel(TIMEOUT).orElseThrow();
        remote.send("bye");
        remote.close();
        await(() -> local.readyState() != DataChannelState.OPEN, "the peer's close to arrive");
        // The message the peer sent before closing is still taken, and the echo that follows fails as I/O
        assertEquals(new DataChannelMessage.Text("bye"), local.receive());
        assertThrows(ClosedChannelException.class, () -> local.send("echo: bye"));
        assertThrows(ClosedChannelException.class, () -> local.send(new DataChannelMessage.Text("x"),
                Duration.ofSeconds(1)));
    }
}
