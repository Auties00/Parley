package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.cc.CongestionSignal;
import com.github.auties00.parley.cc.TrendlineEstimator;
import com.github.auties00.parley.dtls.DtlsRole;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/// One datagram from a send on a data channel's datagram view to its push delivery on the other side's view, as
/// [DataChannelDatagramBenchmark] measures it over the in-memory path, with a [CongestionSignal] of the application's
/// own set on the sending view: after every send the view reads the channel's buffered amount and reports it, on the
/// sending thread, to a signal that runs a delay trend over the level. Against `sendAndDeliver[path=memory,size=200]`
/// of that benchmark, the figures are the cost of the report.
///
/// Run with `-prof com.github.auties00.parley.jmh.ThreadParkProfiler`: the report hands nothing to another thread.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelDatagramSignalBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// A signal that reads the growth of the send buffer between two reports as queueing delay at a nominal rate
    /// and feeds it to a trendline, as a controller for a tunnelled path would.
    static final class LevelTrend implements CongestionSignal {
        private final TrendlineEstimator trendline = new TrendlineEstimator();
        private long lastNanos = Long.MIN_VALUE;
        private long lastLevel;
        long reports;

        @Override
        public synchronized void onSendBufferLevel(long bytes, long nanos) {
            reports++;
            if (lastNanos != Long.MIN_VALUE) {
                var spacing = nanos - lastNanos;
                // 1 Mbit/s: 8,000 ns per byte
                trendline.update(spacing, spacing + (bytes - lastLevel) * 8_000L, nanos);
            }
            lastNanos = nanos;
            lastLevel = bytes;
        }
    }

    private AutoCloseable resources;
    private DataChannelDatagramTransport sender;
    private ByteBuffer payload;
    private LevelTrend signal;

    /// The datagrams the receiving view delivered, written on the delivering thread.
    private volatile long received;

    @Setup
    public void setup() throws Exception {
        var a = new DataChannelBenchmark.Pipe();
        var b = new DataChannelBenchmark.Pipe();
        a.connect(b);
        var client = SctpTransport.overDatagrams(a, SctpConfig.defaults());
        var server = SctpTransport.overDatagrams(b, SctpConfig.defaults());
        var serverStart = Thread.ofVirtual().start(() -> {
            try {
                server.start(DtlsRole.SERVER, 5000, 0, TIMEOUT);
            } catch (IOException | InterruptedException exception) {
                throw new IllegalStateException(exception);
            }
        });
        client.start(DtlsRole.CLIENT, 5000, 0, TIMEOUT);
        serverStart.join();
        var local = client.createDataChannel("bench", DataChannelInit.reliable().withNegotiatedId(0));
        var remote = server.createDataChannel("bench", DataChannelInit.reliable().withNegotiatedId(0));
        local.awaitOpen(TIMEOUT);
        remote.awaitOpen(TIMEOUT);
        resources = () -> {
            client.close();
            server.close();
        };
        sender = local.asDatagramTransport(53);
        signal = new LevelTrend();
        sender.setCongestionSignal(signal, System::nanoTime);
        remote.asDatagramTransport(53).setReceiver((packet, _) -> received++);
        payload = ByteBuffer.allocate(200);
    }

    @TearDown
    public void tearDown() throws Exception {
        if (signal.reports == 0) {
            throw new IllegalStateException("the signal heard no report");
        }
        resources.close();
    }

    /// Sends a datagram, which reports the buffered amount to the signal, and waits for its delivery on the other
    /// side.
    @Benchmark
    public long sendAndDeliver() throws IOException {
        sender.send(payload);
        var target = sender.datagramsSent();
        while (received < target) {
            Thread.onSpinWait();
        }
        return target;
    }
}
