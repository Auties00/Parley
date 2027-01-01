package com.github.auties00.parley.it;

import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/// Parley's receive path for one video stream on a manual clock: a [VideoFrameAssembler] fed the packets in their
/// order, the clock moving one frame interval each time the RTP timestamp changes, so the waits for missing packets
/// and the key frame requests run deterministically, whatever the speed of the machine.
final class ManualReceivePath implements FeedbackSink {
    /// The time between two frames at 30 frames per second, in nanoseconds.
    private static final long FRAME_INTERVAL_NANOS = 33_333_333L;

    /// The manual time.
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    /// The key frame requests the assembler sent.
    private final AtomicInteger keyFrameRequests = new AtomicInteger();

    /// The retransmission requests the assembler sent.
    private final AtomicInteger retransmissionRequests = new AtomicInteger();

    /// The assembler.
    private final VideoFrameAssembler assembler;

    /// The frames the assembler released, in release order.
    private final List<EncodedFrame> frames = new ArrayList<>();

    /// Creates the receive path of a stream.
    ///
    /// @param format          the stream's payload format
    /// @param retransmissions whether the assembler asks for lost packets
    ManualReceivePath(PayloadFormat format, boolean retransmissions) {
        var config = VideoAssemblerConfig.defaults().withClock(now::get).withRetransmissions(retransmissions);
        this.assembler = VideoFrameAssembler.create(format, config, this);
    }

    /// Runs packets through the assembler, then lets the clock run until every wait expired, and returns the frames it
    /// released.
    ///
    /// @param packets the packets, in arrival order
    /// @return every frame released, in release order
    List<EncodedFrame> receive(List<RtpPacket> packets) {
        var lastTimestamp = Long.MIN_VALUE;
        for (var packet : packets) {
            if (packet.timestamp() != lastTimestamp) {
                if (lastTimestamp != Long.MIN_VALUE) {
                    now.addAndGet(FRAME_INTERVAL_NANOS);
                }
                lastTimestamp = packet.timestamp();
                drain();
            }
            assembler.insert(packet, now.get());
            drain();
        }
        for (var step = 0; step < 100; step++) {
            now.addAndGet(FRAME_INTERVAL_NANOS);
            drain();
        }
        assembler.close();
        return List.copyOf(frames);
    }

    /// One packet as it reaches the receiver.
    ///
    /// @param packet       the packet
    /// @param arrivalNanos when it arrives, in nanoseconds after the first packet was sent
    record Arrival(RtpPacket packet, long arrivalNanos) {
    }

    /// Runs packets through the assembler at their arrival times, then lets the clock run until every wait expired,
    /// and returns the frames it released.
    ///
    /// @param arrivals the packets, sorted by arrival time
    /// @return every frame released, in release order
    List<EncodedFrame> receiveAt(List<Arrival> arrivals) {
        var start = now.get();
        for (var arrival : arrivals) {
            var at = start + arrival.arrivalNanos();
            if (at < now.get()) {
                throw new IllegalArgumentException("arrivals out of order");
            }
            now.set(at);
            drain();
            assembler.insert(arrival.packet(), now.get());
            drain();
        }
        for (var step = 0; step < 100; step++) {
            now.addAndGet(FRAME_INTERVAL_NANOS);
            drain();
        }
        assembler.close();
        return List.copyOf(frames);
    }

    /// Moves every frame the assembler releases now into `frames`.
    private void drain() {
        while (true) {
            var frame = assembler.poll();
            if (frame.isEmpty()) {
                return;
            }
            frames.add(frame.get());
        }
    }

    /// {@return the key frame requests the assembler sent}
    int keyFrameRequests() {
        return keyFrameRequests.get();
    }

    /// {@return the retransmission requests the assembler sent}
    int retransmissionRequests() {
        return retransmissionRequests.get();
    }

    @Override
    public void requestKeyFrame() {
        keyFrameRequests.incrementAndGet();
    }

    @Override
    public void requestRetransmission(List<Integer> sequences) {
        retransmissionRequests.incrementAndGet();
    }

    /// {@return the bytes of an RTP packet written with Parley's writer}
    ///
    /// @param payload     the payload
    /// @param payloadType the payload type
    /// @param sequence    the sequence number, taken modulo 2^16
    /// @param timestamp   the RTP timestamp, taken modulo 2^32
    /// @param ssrc        the source
    static byte[] write(PacketizedPayload payload, int payloadType, int sequence, long timestamp, long ssrc) {
        var packet = RtpPacketWriter.into(ByteBuffer.allocate(RtpPacket.FIXED_HEADER_LENGTH + payload.length()))
                .payloadType(payloadType)
                .marker(payload.marker())
                .sequence(sequence & 0xFFFF)
                .timestamp(timestamp & 0xFFFF_FFFFL)
                .ssrc(ssrc)
                .payload(payload.payload())
                .finish();
        var bytes = new byte[packet.remaining()];
        packet.get(bytes);
        return bytes;
    }
}
