package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.CustomRtcp;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpCodecRegistry;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.rtcp.UnknownRtcp;

import java.util.List;

/// Observes what a sender-side congestion controller needs: every packet that actually left, and every piece of
/// congestion feedback the peer returned: transport-wide feedback, RFC 8888 congestion control feedback, REMB,
/// reception reports, and the packets of formats the session does not interpret.
///
/// # Threading
///
/// [#onPacketSent] is called on whatever thread sent the packet (the scheduler's); the feedback callbacks on the
/// transport's RTCP reader thread. Implementations synchronize themselves and must not block.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01 draft-holmer-rmcat-transport-wide-cc-extensions-01: RTP Extensions for Transport-wide Congestion Control
/// @spec https://datatracker.ietf.org/doc/html/draft-alvestrand-rmcat-remb-03 RTCP message for Receiver Estimated Maximum Bitrate
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
public interface TransportFeedbackObserver {
    /// Called after a packet was written to the transport.
    ///
    /// @param packet the packet
    void onPacketSent(SentPacket packet);

    /// Called for every transport-wide feedback packet received.
    ///
    /// @param feedback     the feedback
    /// @param arrivalNanos when it arrived, in nanoseconds of the session's clock
    void onTransportFeedback(TransportFeedback feedback, long arrivalNanos);

    /// Called for every REMB received.
    ///
    /// @param remb         the estimate
    /// @param arrivalNanos when it arrived, in nanoseconds of the session's clock
    void onRemb(Remb remb, long arrivalNanos);

    /// Called for the reception reports about local send streams that one sender or receiver report carried.
    ///
    /// @param reports      the report blocks about local SSRCs, never empty
    /// @param rttNanos     the round-trip time measured from these reports, or `-1` when none carried a usable
    ///                     `LSR`
    /// @param arrivalNanos when the report arrived, in nanoseconds of the session's clock
    void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos);

    /// Called for every RFC 8888 congestion control feedback received, which names packets by SSRC and RTP sequence
    /// number instead of a transport-wide sequence number.
    ///
    /// @implSpec The default implementation ignores the feedback.
    ///
    /// @param feedback     the feedback
    /// @param arrivalNanos when it arrived, in nanoseconds of the session's clock
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    default void onCongestionControlFeedback(CongestionControlFeedback feedback, long arrivalNanos) {
    }

    /// Called after a compound RTCP packet measured the round-trip time, from the reception reports about local send
    /// streams or from the extended reports answering the session's receiver reference times, with the latest value
    /// [RtpSession#roundTripTime()] returns from then on.
    ///
    /// @implSpec The default implementation ignores the measurement.
    ///
    /// @param rttNanos     the round-trip time, in nanoseconds, never negative
    /// @param arrivalNanos when the packet that carried it arrived, in nanoseconds of the session's clock
    /// @spec https://www.rfc-editor.org/rfc/rfc3611.html RFC 3611: RTP Control Protocol Extended Reports (RTCP XR)
    default void onRoundTripTime(long rttNanos, long arrivalNanos) {
    }

    /// Called for every received RTCP packet the session does not interpret itself: each [CustomRtcp] an
    /// [RtcpCodecRegistry] decoded, those that carry a NACK or a PLI included, and each [UnknownRtcp]. A congestion
    /// controller of the application's own reads its feedback here, in the format its peer sends.
    ///
    /// @implSpec The default implementation ignores the packet.
    ///
    /// @param packet       the packet
    /// @param arrivalNanos when it arrived, in nanoseconds of the session's clock
    default void onRtcp(RtcpPacket packet, long arrivalNanos) {
    }
}
