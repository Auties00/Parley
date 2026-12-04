package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/// A non-blocking send the channel refuses: a message larger than the maximum message size, and a message for a send
/// buffer that a stalled path filled, as a producer that polls `send` retries it. A refused send copies nothing, so
/// what it allocates is the exception alone, whatever the message size.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelRefusedSendBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private SctpTransport client;
    private SctpTransport server;
    private DataChannel local;
    private ByteBuffer oversized;
    private ByteBuffer message;
    private Pipe clientSide;

    /// One end of an in-memory datagram path that hands each datagram to the other end's receiver on the sending
    /// thread, or drops it once stalled.
    static final class Pipe implements DatagramTransport {
        private volatile Pipe peer;
        private volatile boolean stalled;
        private volatile PacketReceiver receiver = (_, _) -> {
        };

        @Override
        public void send(ByteBuffer datagram) {
            if (!stalled) {
                peer.receiver.receive(datagram, System.nanoTime());
            }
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
        clientSide = new Pipe();
        var serverSide = new Pipe();
        clientSide.peer = serverSide;
        serverSide.peer = clientSide;
        client = SctpTransport.overDatagrams(clientSide, SctpConfig.defaults());
        server = SctpTransport.overDatagrams(serverSide, SctpConfig.defaults());
        var serverStart = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, TIMEOUT);
            } catch (IOException | InterruptedException exception) {
                throw new IllegalStateException(exception);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, SctpConfig.DEFAULT_MAX_MESSAGE_SIZE, TIMEOUT);
        serverStart.join();
        local = client.createDataChannel("refused", DataChannelInit.reliable());
        server.acceptDataChannel(TIMEOUT).orElseThrow();
        oversized = ByteBuffer.allocate(1024 * 1024);
        message = ByteBuffer.allocate(64 * 1024);
        clientSide.stalled = true;
        try {
            while (true) {
                local.send(message);
            }
        } catch (DataChannelBufferFullException _) {
            // The channel's send buffer is full
        }
    }

    @TearDown
    public void tearDown() {
        client.close();
        server.close();
    }

    /// Sends a 1 MiB message past the 256 KiB maximum message size.
    @Benchmark
    public Object sendOversized() throws IOException {
        try {
            local.send(oversized);
            return null;
        } catch (IllegalArgumentException exception) {
            return exception;
        }
    }

    /// Sends a 64 KiB message to a full send buffer.
    @Benchmark
    public Object sendFull() throws IOException {
        try {
            local.send(message);
            return null;
        } catch (DataChannelBufferFullException exception) {
            return exception;
        }
    }
}
