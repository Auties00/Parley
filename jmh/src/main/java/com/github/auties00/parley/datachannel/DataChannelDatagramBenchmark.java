package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsVersion;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/// One datagram from a send on a data channel's datagram view to its push delivery on the other side's view, over an
/// in-memory datagram path that delivers on the sending thread (`path=memory`, no DTLS) or over real DTLS 1.2
/// associations on that path (`path=dtls`): the copy into the message the association takes, the association, and
/// the copy into the receiving view's reused buffer. The receiver runs on the thread that delivered the packet, so
/// the operation waits for it by spinning, which parks nothing.
///
/// Run with `-prof com.github.auties00.parley.jmh.ThreadParkProfiler` to count the parks each datagram costs, against
/// those of [DataChannelBenchmark], whose reader blocks in `receive()`.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelDatagramBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    /// The size of one datagram, in bytes: an audio packet and a full video packet.
    @Param({"200", "1000"})
    public int size;

    /// The path under the associations.
    @Param({"memory", "dtls"})
    public String path;

    private AutoCloseable resources;
    private DataChannelDatagramTransport sender;
    private ByteBuffer payload;

    /// The datagrams the receiving view delivered, written on the delivering thread.
    private volatile long received;

    @Setup
    public void setup() throws Exception {
        DataChannel local;
        DataChannel remote;
        if (path.equals("dtls")) {
            var channels = DtlsDataChannels.connect(DtlsVersion.DTLS_1_2);
            resources = channels;
            local = channels.local();
            remote = channels.remote();
        } else {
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
            local = client.createDataChannel("bench", DataChannelInit.reliable().withNegotiatedId(0));
            remote = server.createDataChannel("bench", DataChannelInit.reliable().withNegotiatedId(0));
            local.awaitOpen(TIMEOUT);
            remote.awaitOpen(TIMEOUT);
            resources = () -> {
                client.close();
                server.close();
            };
        }
        sender = local.asDatagramTransport(53);
        remote.asDatagramTransport(53).setReceiver((packet, _) -> received++);
        payload = ByteBuffer.allocate(size);
    }

    @TearDown
    public void tearDown() throws Exception {
        resources.close();
    }

    /// Sends a datagram and waits for its delivery on the other side.
    @Benchmark
    public long sendAndDeliver() throws IOException {
        sender.send(payload);
        // A datagram the view dropped is never delivered, so the wait counts only those it sent
        var target = sender.datagramsSent();
        while (received < target) {
            Thread.onSpinWait();
        }
        return target;
    }
}
