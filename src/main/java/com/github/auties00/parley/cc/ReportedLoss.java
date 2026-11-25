package com.github.auties00.parley.cc;

/// The losses RFC 8888 congestion control feedback reported for one SSRC, the counts webrtc-stats exposes as
/// `packetsReportedAsLost` and `packetsReportedAsLostButRecovered`.
///
/// A sequence number counts once in `packetsReportedAsLost`, the first time a report said it was not received,
/// however many overlapping reports repeat that; it counts in `packetsReportedAsLostButRecovered` when a later report
/// says it was received.
///
/// @param packetsReportedAsLost             the sequence numbers a report said were not received (`R = 0`)
/// @param packetsReportedAsLostButRecovered the sequence numbers among them a later report said were received
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
public record ReportedLoss(long packetsReportedAsLost, long packetsReportedAsLostButRecovered) {
    /// Checks the counts.
    ///
    /// @throws IllegalArgumentException if a count is negative, or more packets were recovered than reported lost
    public ReportedLoss {
        if (packetsReportedAsLost < 0 || packetsReportedAsLostButRecovered < 0
                || packetsReportedAsLostButRecovered > packetsReportedAsLost) {
            throw new IllegalArgumentException("invalid reported losses: " + packetsReportedAsLost + " lost, "
                    + packetsReportedAsLostButRecovered + " recovered");
        }
    }
}
