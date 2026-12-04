package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/// Eight channels of one association, each sending one message and taking it on the other side from its own thread,
/// over an in-memory datagram path (no DTLS): what the association's threads cost when every packet could wake every
/// thread waiting on it.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Threads(8)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelConcurrencyBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private SctpTransport client;
    private SctpTransport server;

    @Setup
    public void setup() throws Exception {
        var a = new DataChannelBenchmark.Pipe();
        var b = new DataChannelBenchmark.Pipe();
        a.connect(b);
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
    }

    @TearDown
    public void tearDown() {
        client.close();
        server.close();
    }

    /// One channel pair per benchmark thread, negotiated on a stream of its own.
    @State(Scope.Thread)
    public static class Channel {
        private static final java.util.concurrent.atomic.AtomicInteger NEXT_ID = new java.util.concurrent.atomic.AtomicInteger();

        private DataChannel local;
        private DataChannel remote;
        private final DataChannelMessage message = new DataChannelMessage.Binary(ByteBuffer.allocate(1000));

        @Setup
        public void setup(DataChannelConcurrencyBenchmark association) throws IOException {
            var init = DataChannelInit.reliable().withNegotiatedId(NEXT_ID.getAndIncrement());
            local = association.client.createDataChannel("concurrent", init);
            remote = association.server.createDataChannel("concurrent", init);
        }

        @TearDown
        public void tearDown() {
            local.close();
            remote.close();
        }
    }

    /// Sends a 1000-byte message on this thread's channel, waiting for room, and takes it on the other side.
    @Benchmark
    public DataChannelMessage roundTrip(Channel channel) throws Exception {
        channel.local.send(channel.message, TIMEOUT);
        return channel.remote.receive();
    }
}
