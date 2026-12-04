package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/// One data channel message from a send to its receive on the other side of an SCTP association over an in-memory
/// datagram path (no DTLS): the copies and allocations of the data channel layer and the sctp socket.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The size of one message, in bytes: below one packet, and above several.
    @Param({"1000", "16384"})
    public int size;

    private SctpTransport client;
    private SctpTransport server;
    private DataChannel local;
    private DataChannel remote;
    private ByteBuffer payload;
    private String text;
    private DataChannelMessage message;

    /// One end of an in-memory datagram path that hands each datagram to the other end's receiver on the sending
    /// thread.
    static final class Pipe implements DatagramTransport {
        private volatile Pipe peer;
        private volatile PacketReceiver receiver = (_, _) -> {
        };

        /// Joins this end and `other` into one path.
        void connect(Pipe other) {
            peer = other;
            other.peer = this;
        }

        @Override
        public void send(ByteBuffer datagram) {
            peer.receiver.receive(datagram, System.nanoTime());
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

    @Setup
    public void setup() throws Exception {
        var a = new Pipe();
        var b = new Pipe();
        a.peer = b;
        b.peer = a;
        client = SctpTransport.overDatagrams(a, SctpConfig.defaults());
        server = SctpTransport.overDatagrams(b, SctpConfig.defaults());
        var serverStart = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, 0, TIMEOUT);
            } catch (IOException | InterruptedException exception) {
                throw new IllegalStateException(exception);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, 0, TIMEOUT);
        serverStart.join();
        local = client.createDataChannel("bench", DataChannelInit.reliable());
        remote = server.acceptDataChannel(TIMEOUT).orElseThrow();
        payload = ByteBuffer.allocate(size);
        text = "x".repeat(size);
        message = new DataChannelMessage.Binary(payload);
    }

    @TearDown
    public void tearDown() {
        client.close();
        server.close();
    }

    /// Sends a binary message and takes it on the other side.
    @Benchmark
    public DataChannelMessage binary() throws Exception {
        local.send(payload);
        return remote.receive();
    }

    /// Sends a binary message with the send that waits for room, which finds it at once, and takes it on the other
    /// side.
    @Benchmark
    public DataChannelMessage binaryTimed() throws Exception {
        local.send(message, TIMEOUT);
        return remote.receive();
    }

    /// Sends a text message and takes it on the other side.
    @Benchmark
    public DataChannelMessage text() throws Exception {
        local.send(text);
        return remote.receive();
    }
}
