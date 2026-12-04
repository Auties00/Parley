package com.github.auties00.parley.datachannel;

import com.github.auties00.sctp.PayloadProtocolId;
import com.github.auties00.sctp.SocketEvent;
import com.github.auties00.sctp.StreamId;
import com.github.auties00.sctp.association.EventSink;
import com.github.auties00.sctp.association.SctpOptions;
import com.github.auties00.sctp.packet.DataFragment;
import com.github.auties00.sctp.packet.chunk.SackChunk;
import com.github.auties00.sctp.sequence.FragmentSequenceNumber;
import com.github.auties00.sctp.sequence.MessageId;
import com.github.auties00.sctp.sequence.OutgoingMessageId;
import com.github.auties00.sctp.sequence.StreamKey;
import com.github.auties00.sctp.sequence.StreamSequenceNumber;
import com.github.auties00.sctp.sequence.TransmissionSequenceNumber;
import com.github.auties00.sctp.timer.SocketTime;
import com.github.auties00.sctp.transmit.DataToSend;
import com.github.auties00.sctp.transmit.RetransmissionQueue;
import org.openjdk.jmh.annotations.*;

import java.util.List;
import java.util.concurrent.TimeUnit;

/// Hands the retransmission queue a SACK with one gap ack block while {@value #WINDOW} chunks are outstanding behind
/// one missing chunk, as every SACK of a bulk transfer is from the loss of a packet until its retransmission arrives:
/// the block covers every chunk but the missing one, all of them acknowledged by earlier SACKs, so the SACK changes
/// nothing and what it costs and allocates is what walking the block does.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SctpSackBenchmark {
    /// The chunks outstanding, a window a bulk transfer over a fast path reaches.
    static final int WINDOW = 1_024;

    /// The room of a packet of the data channels' maximum size, in whole words, less the SCTP common header.
    private static final int ROOM = (SctpTransport.DEFAULT_MTU - 12) & ~3;

    private RetransmissionQueue retransmissions;
    private SackChunk sack;
    private SocketTime now;

    @Setup
    public void setup() {
        now = SocketTime.zero();
        retransmissions = new RetransmissionQueue(new EventSink() {
            @Override
            public void add(SocketEvent event) {
            }

            @Override
            public SocketEvent nextEvent() {
                return null;
            }
        }, new TransmissionSequenceNumber(1), 5_242_880, SctpOptions.defaults(), true, false);
        // A window wide enough to have every chunk in flight at once
        retransmissions.setCwnd(5_242_880);
        var payload = new byte[1_000];
        var messages = new int[1];
        while (retransmissions.unackedItems() < WINDOW) {
            retransmissions.getChunksToSend(now, ROOM, (_, _) -> {
                var message = messages[0]++;
                return new DataToSend(new OutgoingMessageId(message), new DataFragment(
                        StreamKey.ordered(new StreamId(1)), new StreamSequenceNumber(message), new MessageId(message),
                        new FragmentSequenceNumber(0), new PayloadProtocolId(53), payload, true, true),
                        0xFFFF, SocketTime.infiniteFuture(), null);
            });
        }
        // TSN 1 is missing, TSN 2 to the last one arrived
        sack = new SackChunk(new TransmissionSequenceNumber(0), 5_242_880,
                List.of(new SackChunk.GapAckBlock(2, WINDOW)), List.of());
        retransmissions.handleSack(now, sack);
    }

    /// Handles the SACK again, as the queue does for each one the peer sends until the missing chunk arrives.
    @Benchmark
    public RetransmissionQueue.SackResult gapAckBlock() {
        return retransmissions.handleSack(now, sack);
    }
}
