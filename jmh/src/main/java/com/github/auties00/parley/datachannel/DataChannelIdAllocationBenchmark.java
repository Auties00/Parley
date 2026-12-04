package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// Stream id allocation for many in-band channels created before the association is up, all under the transport's
/// lock: creating them once the DTLS role is known (each gets its id at once), and learning the role after creating
/// them (every id is assigned then, as a remote description is applied). Each operation is one whole batch on a fresh
/// transport whose datagrams are dropped, so the time is the allocation's alone and should grow linearly with the
/// number of channels.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelIdAllocationBenchmark {
    /// The channels of one batch.
    @Param({"256", "2048"})
    public int channels;

    private SctpTransport transport;

    /// A lower layer that drops every datagram, so the transport never connects.
    private static final class Drop implements DatagramTransport {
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
    }

    /// State for [#negotiateAfterCreate()]: a transport whose channels wait for the role.
    @State(Scope.Thread)
    public static class Created {
        private SctpTransport transport;

        @Setup(Level.Invocation)
        public void setup(DataChannelIdAllocationBenchmark benchmark) throws IOException {
            transport = SctpTransport.overDatagrams(new Drop(), SctpConfig.defaults());
            for (var index = 0; index < benchmark.channels; index++) {
                transport.createDataChannel("c" + index, DataChannelInit.reliable());
            }
        }

        @TearDown(Level.Invocation)
        public void tearDown() {
            transport.close();
        }
    }

    @Setup(Level.Invocation)
    public void setup() {
        transport = SctpTransport.overDatagrams(new Drop(), SctpConfig.defaults());
        transport.negotiate(DtlsRole.CLIENT);
    }

    @TearDown(Level.Invocation)
    public void tearDown() {
        transport.close();
    }

    /// Creates the batch on a transport that knows its role, each channel taking the lowest free id.
    @Benchmark
    public DataChannel createWithRole() throws IOException {
        DataChannel last = null;
        for (var index = 0; index < channels; index++) {
            last = transport.createDataChannel("c", DataChannelInit.reliable());
        }
        return last;
    }

    /// Learns the role once the batch waits, assigning every channel its id.
    @Benchmark
    public SctpTransport negotiateAfterCreate(Created created) {
        created.transport.negotiate(DtlsRole.SERVER);
        return created.transport;
    }
}
