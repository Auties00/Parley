package com.github.auties00.parley.datachannel;

import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// The per-message work of the data channel layer outside the association: measuring a text message, decoding a
/// received text message out of the association's lent buffer, encoding a binary message for the wire, wrapping a
/// received binary payload in a message without copying it, and handing a received message to a channel whose reader
/// takes it at once.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelMessageBenchmark {
    /// The size of one message, in bytes.
    @Param({"1000", "16384"})
    public int size;

    private DataChannelMessage.Text text;
    private DataChannelMessage.Binary binary;
    private ByteBuffer received;
    private SctpTransport transport;
    private DataChannel channel;
    private List<ReceivedMessage> delivery;

    @Setup
    public void setup() {
        text = new DataChannelMessage.Text("x".repeat(size - 3) + "\u20ac");
        binary = new DataChannelMessage.Binary(ByteBuffer.allocate(size));
        received = ByteBuffer.wrap(text.value().getBytes(StandardCharsets.UTF_8)).asReadOnlyBuffer();
        transport = SctpTransport.overDatagrams(new DataChannelBenchmark.Pipe(), SctpConfig.defaults());
        try {
            channel = transport.createDataChannel("drain", DataChannelInit.reliable().withNegotiatedId(1));
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
        delivery = List.of(new ReceivedMessage(binary, size));
    }

    @TearDown
    public void tearDown() {
        transport.close();
    }

    /// Measures the UTF-8 size of a text message, as the receive bounds and the statistics do several times per
    /// message.
    @Benchmark
    public int textSizeBytes() {
        return text.sizeBytes();
    }

    /// Decodes a received text message from a read-only buffer, as the dispatcher does for every one.
    @Benchmark
    public Object decodeText() {
        return transport.decode(PayloadProtocol.STRING, received, 0);
    }

    /// Wraps a received binary payload in a message without copying it, as the dispatcher does for every one.
    @Benchmark
    public Object adoptBinary() {
        return DataChannelMessage.Binary.adopt(received);
    }

    /// Queues a received message on a channel and takes it, as a reader keeping up with the association does for
    /// every message: the receive budget's bookkeeping should add nothing to the allocation rate (`-prof gc`).
    @Benchmark
    public Object deliverAndTake() throws Exception {
        channel.deliver(delivery);
        return channel.receive();
    }

    /// Encodes a binary message for the wire, as every send of a [DataChannelMessage.Binary] does.
    @Benchmark
    public Object encodeBinary() {
        return DataChannel.encode(binary);
    }
}
