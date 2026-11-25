package com.github.auties00.parley.jitter;

import java.util.List;

/// Where a [VideoFrameAssembler] sends the feedback it asks of the sender: a key frame request (a PLI, or a FIR when
/// the stream has no PLI) and retransmission requests (generic NACKs).
///
/// The assembler calls the sink outside its own lock, on the thread that inserted a packet or polled for a frame;
/// the sink may block briefly to send RTCP but must not call back into the assembler.
///
/// @implSpec An implementation sends the requests to the stream's sender, or drops the ones the session did not
/// negotiate (no `nack`, no `nack pli`). It must be safe to call from any thread, one call at a time per assembler.
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html RFC 5104: Codec Control Messages in the RTP Audio-Visual Profile with Feedback (AVPF)
public interface FeedbackSink {
    /// A sink that drops every request.
    FeedbackSink NONE = new FeedbackSink() {
        @Override
        public void requestKeyFrame() {
        }

        @Override
        public void requestRetransmission(List<Integer> sequences) {
        }
    };

    /// Asks the sender for a key frame, because the stream cannot be decoded until one arrives.
    void requestKeyFrame();

    /// Asks the sender to retransmit packets.
    ///
    /// @param sequences the 16-bit sequence numbers of the missing packets, in increasing order, unmodifiable
    void requestRetransmission(List<Integer> sequences);

    /// Tells the sender side that a key frame was assembled, so the packets sent before it no longer need to be
    /// asked for; the default does nothing.
    ///
    /// A receive stream that NACKs on its own keeps asking for a packet lost before the key frame until its retries
    /// run out, and then asks for a key frame the receiver no longer needs; forwarding this report to
    /// [com.github.auties00.parley.rtp.session.RtpReceiveStream#keyFrameReceived(int)] stops it.
    ///
    /// @param firstSequence the 16-bit sequence number of the key frame's first packet
    default void keyFrameReceived(int firstSequence) {
    }
}
