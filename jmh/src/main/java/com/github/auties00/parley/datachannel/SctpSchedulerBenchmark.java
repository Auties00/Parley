package com.github.auties00.parley.datachannel;

import com.github.auties00.sctp.Message;
import com.github.auties00.sctp.PayloadProtocolId;
import com.github.auties00.sctp.SocketEvent;
import com.github.auties00.sctp.StreamId;
import com.github.auties00.sctp.association.EventSink;
import com.github.auties00.sctp.association.SctpOptions;
import com.github.auties00.sctp.association.SendOptions;
import com.github.auties00.sctp.timer.SocketTime;
import com.github.auties00.sctp.transmit.DataToSend;
import com.github.auties00.sctp.transmit.SendQueue;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// Produces one DATA or I-DATA chunk from a send queue with an 8 KiB message waiting on each of [#streams] streams, as
/// the association does for every chunk it sends while that many data channels hold queued data: what choosing the
/// stream costs as the number of busy streams grows, which the socket pays under its lock for every chunk. A stream
/// whose message ends gets another one, so the number of busy streams stays the same. With interleaving the queue
/// starts a new message only while the started ones fit in half a 256 KiB window, so most chunks are chosen while the
/// stream the scheduler proposes may not start one.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SctpSchedulerBenchmark {
    /// The payload of every DATA chunk a data channel packet carries: its maximum size less the SCTP common header
    /// and the I-DATA chunk header.
    private static final int CHUNK = SctpTransport.DEFAULT_MTU - 12 - 20 & ~3;

    /// The size of each queued message, several chunks long.
    private static final int MESSAGE = 8 * 1024;

    private static final byte[] PAYLOAD = new byte[MESSAGE];

    /// The streams holding a queued message.
    @Param({"1", "100", "1000", "16000"})
    public int streams;

    /// Whether the queue interleaves the fragments of messages on different streams (RFC 8260).
    @Param({"false", "true"})
    public boolean interleaved;

    private SendQueue queue;
    private SocketTime now;

    @Setup
    public void setup() {
        queue = new SendQueue(CHUNK, SctpOptions.defaults(), new EventSink() {
            @Override
            public void add(SocketEvent event) {
            }

            @Override
            public SocketEvent nextEvent() {
                return null;
            }
        });
        queue.enableMessageInterleaving(interleaved);
        if (interleaved) {
            queue.limitInterleavedMessages(256 * 1024);
        }
        now = SocketTime.zero();
        for (var stream = 0; stream < streams; stream++) {
            enqueue(stream);
        }
    }

    private void enqueue(int stream) {
        queue.add(now, new Message(new StreamId(stream), new PayloadProtocolId(53), ByteBuffer.wrap(PAYLOAD)),
                SendOptions.defaults());
    }

    /// Produces the next chunk, and queues another message on its stream when the chunk ends its message.
    @Benchmark
    public DataToSend produce() {
        var chunk = queue.produce(now, CHUNK);
        var data = chunk.data();
        if (data.isEnd()) {
            enqueue(data.streamKey().id().value());
        }
        return chunk;
    }
}
