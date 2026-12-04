package com.github.auties00.parley.datachannel;

import com.github.auties00.sctp.PayloadProtocolId;
import com.github.auties00.sctp.SocketEvent;
import com.github.auties00.sctp.StreamId;
import com.github.auties00.sctp.association.EventSink;
import com.github.auties00.sctp.association.SctpOptions;
import com.github.auties00.sctp.packet.DataFragment;
import com.github.auties00.sctp.packet.PacketParseException;
import com.github.auties00.sctp.packet.SctpPacket;
import com.github.auties00.sctp.packet.chunk.DataChunk;
import com.github.auties00.sctp.packet.chunk.SackChunk;
import com.github.auties00.sctp.receive.DataTracker;
import com.github.auties00.sctp.sequence.FragmentSequenceNumber;
import com.github.auties00.sctp.sequence.MessageId;
import com.github.auties00.sctp.sequence.StreamKey;
import com.github.auties00.sctp.sequence.StreamSequenceNumber;
import com.github.auties00.sctp.sequence.TransmissionSequenceNumber;
import com.github.auties00.sctp.timer.SocketTime;
import com.github.auties00.sctp.transmit.RetransmissionQueue;
import com.github.auties00.sctp.transmit.SentChunk;
import org.openjdk.jmh.annotations.*;

import java.util.List;
import java.util.concurrent.TimeUnit;

/// Builds one SCTP packet holding a SACK, as the association does for every acknowledgement it sends, and parses one
/// full DATA packet, as it does for every packet of a transfer: what building a small packet allocates, against the
/// 1191-byte maximum packet size data channels use (1188 once rounded down to whole words), and what parsing a packet of user data allocates besides the
/// packet itself, which its user data is a view of; and asks the retransmission queue for the data chunks of a packet
/// when nothing waits to be retransmitted or sent, as the association does each time it fills a packet without loss;
/// and receives DATA that opens {@value #GAPS} gaps, every other TSN from the highest down, then fills them, as a peer
/// that reorders or withholds chunks within the accepted TSN window makes the receiver do.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SctpPacketBenchmark {
    /// The gaps one [#gapFlood()] opens; its TSNs stay within the 100,000 a receiver accepts past its cumulative TSN.
    static final int GAPS = 20_000;

    private SackChunk sack;
    private SctpOptions options;
    private byte[] dataPacket;
    private RetransmissionQueue retransmissions;

    @Setup
    public void setup() {
        sack = new SackChunk(new TransmissionSequenceNumber(1234), 5_242_880, List.of(), List.of());
        options = SctpOptions.defaults();
        // The largest DATA chunk a packet of the data channels' maximum size carries, sized from the room the builder
        // leaves, which rounds the maximum packet size down to whole 4-byte words
        var builder = SctpPacket.builder(0x01020304, 5000, 5000, SctpTransport.DEFAULT_MTU);
        var data = new DataFragment(StreamKey.ordered(new StreamId(1)), new StreamSequenceNumber(0), new MessageId(0),
                new FragmentSequenceNumber(0), new PayloadProtocolId(53),
                new byte[builder.bytesRemaining() - DataChunk.HEADER_SIZE], true, true);
        retransmissions = new RetransmissionQueue(new EventSink() {
            @Override
            public void add(SocketEvent event) {
            }

            @Override
            public SocketEvent nextEvent() {
                return null;
            }
        }, new TransmissionSequenceNumber(1), 5_242_880, options, true, false);
        dataPacket = builder.add(new DataChunk(new TransmissionSequenceNumber(1), data)).build();
    }

    /// Parses a packet holding one full DATA chunk, handed over as the socket's reader hands over every packet it
    /// reads, so the user data stays a view of the packet.
    @Benchmark
    public SctpPacket parseData() throws PacketParseException {
        return SctpPacket.fromBytes(dataPacket, options, true);
    }

    /// Opens [#GAPS] gaps in a fresh receiver's TSN sequence, every other TSN from the highest down, then fills them
    /// in order, moving the cumulative TSN over each gap block as it fills.
    @Benchmark
    public TransmissionSequenceNumber gapFlood() {
        var tracker = new DataTracker(new TransmissionSequenceNumber(1001), options);
        var now = SocketTime.zero();
        for (var i = GAPS; i >= 1; i--) {
            tracker.observe(now, new TransmissionSequenceNumber(1000 + 2 * i), false);
        }
        for (var i = 0; i <= GAPS; i++) {
            tracker.observe(now, new TransmissionSequenceNumber(1000 + 2 * i + 1), false);
        }
        return tracker.lastCumulativeAckedTsn();
    }

    /// Builds a packet holding one SACK.
    @Benchmark
    public byte[] buildSack() {
        return SctpPacket.builder(0x01020304, 5000, 5000, SctpTransport.DEFAULT_MTU).add(sack).build();
    }

    /// Asks the retransmission queue for the chunks of a packet when nothing is lost and nothing new waits, as the
    /// association does for every packet it builds: the only allocation left is the returned list, which the queue
    /// appends new data to.
    @Benchmark
    public List<SentChunk> chunksToSendIdle() {
        return retransmissions.getChunksToSend(SocketTime.zero(), (SctpTransport.DEFAULT_MTU - 12) & ~3,
                (maxSize, discard) -> null);
    }
}
