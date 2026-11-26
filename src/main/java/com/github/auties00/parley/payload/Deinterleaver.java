package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;

import java.util.List;

/// Rebuilds the frames of an incoming stream whose packets interleave the units of several frames, so frames cannot
/// be cut from runs of packets: H.265 sent with decoding order numbers across access units (RFC 7798, a stream whose
/// `sprop-max-don-diff` is above zero).
///
/// The packets go in [in sequence number order][#add(ParsedPacket)], once each, parsed by the stream's
/// [Depacketizer], with every lost or malformed one [reported in its place][#skip()]; the frames come out in decoding
/// order. The NAL units of a packet are read from the structure its parse recorded, not from its payload header
/// again. A frame's metadata carries a frame id that counts the frames in decoding order from `1`, frames found
/// incomplete included, and the id of the frame before it as its only dependency (none for a key frame), so a
/// consumer that releases frames by their dependencies stops at the first incomplete frame until the next key frame.
///
/// A deinterleaver belongs to one incoming stream and is not safe for concurrent use. It keeps no reference to the
/// packets passed to it, and the frames it returns own their bytes.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7798.html RFC 7798: RTP Payload Format for High Efficiency Video Coding (HEVC)
public sealed interface Deinterleaver permits H265Deinterleaver {
    /// The counters of a deinterleaver.
    ///
    /// @param malformedPackets packets parsed for another format or a stream without decoding order numbers, dropped
    /// @param lateUnits        NAL units that arrived after a unit later in decoding order was passed on, dropped
    /// @param donViolations    NAL units whose decoding order number is further from the earliest one buffered than
    ///                         `sprop-max-don-diff` allows, kept
    /// @param framesDropped    frames found incomplete (a packet of theirs, or of an unknown frame near them, was
    ///                         lost, or their last packet never came), whose frame ids are skipped
    /// @param framesOutput     frames returned
    /// @param bufferedUnits    NAL units waiting in the de-packetization buffer now
    /// @param bufferedBytes    the bytes of those NAL units
    record Statistics(long malformedPackets, long lateUnits, long donViolations, long framesDropped,
                      long framesOutput, int bufferedUnits, long bufferedBytes) {
    }

    /// Adds the next packet of the stream in sequence number order.
    ///
    /// A packet parsed by a depacketizer of another format, or of a stream without decoding order numbers, is
    /// counted as malformed and treated as lost.
    ///
    /// @param packet the packet, parsed by the stream's [Depacketizer]
    /// @return the frames the packet completes, in decoding order; usually empty
    List<EncodedFrame> add(ParsedPacket packet);

    /// Reports that the next packet in sequence number order was lost: a fragmented NAL unit it interrupts is
    /// dropped, and the frames it may have belonged to are found incomplete.
    void skip();

    /// Passes on every buffered NAL unit, as when no more packets come (the stream paused, or nothing arrived for
    /// longer than the de-packetization buffer should hold).
    ///
    /// @return the frames the buffered units complete, in decoding order, the last one included even without its
    ///         last packet when nothing of it was lost
    List<EncodedFrame> flush();

    /// {@return whether no NAL unit is buffered}
    boolean isEmpty();

    /// Forgets every buffered unit and the decoding order, as after a stream restart; the frame ids continue.
    void reset();

    /// {@return a snapshot of the counters}
    Statistics statistics();
}
