package com.github.auties00.parley.rtp.session;

import java.util.Objects;

/// How a session groups its RTCP reports and feedback into datagrams.
///
/// [#perSession()], the default, is what RFC 3550 describes for a participant: every regular report leaves as one
/// compound packet holding the sender reports of every active send stream, the receiver reports, one source
/// description, the extended report and the feedback that waited for it. [#perSource()] sends one compound packet per
/// local source instead, each led by that source's sender report and followed by its own source description, as a
/// peer that keys or routes each source on its own expects; the reception reports, the extended report and the
/// waiting feedback travel in the first of them.
///
/// Either grouping may also send its feedback standalone ([#withStandaloneFeedback(boolean)]): every NACK, PLI and
/// FIR the session generates then leaves at once in a datagram of its own, without a report before it and carrying
/// one feedback control information entry each (a NACK one `PID`/`BLP` pair, a FIR one entry), as a relay that
/// forwards feedback entry by entry expects. That is reduced-size RTCP sent whether or not `a=rtcp-rsize` was
/// negotiated, and it bypasses the AVPF timing of early feedback, so it suits deployments whose peers are known to
/// accept it. Packets the application hands to [RtpSession#sendRtcp(com.github.auties00.parley.rtp.rtcp.RtcpPacket...)]
/// are sent as given under every policy.
///
/// [RtcpReportContributor]s declare apart where their packets go.
///
/// @apiNote Experimental in 0.x.
/// @param grouping           how the regular reports are grouped
/// @param standaloneFeedback whether the generated feedback leaves standalone, one entry per packet
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1 RFC 3550 section 6.1: RTCP Packet Format
/// @spec https://www.rfc-editor.org/rfc/rfc5506.html RFC 5506: Support for Reduced-Size Real-Time Transport Control Protocol (RTCP): Opportunities and Consequences
public record RtcpCompoundPolicy(Grouping grouping, boolean standaloneFeedback) {
    /// How the regular reports are grouped into compound packets.
    public enum Grouping {
        /// One compound packet per report, covering every local source.
        SESSION,
        /// One compound packet per local source that sends, led by its sender report.
        SOURCE
    }

    /// Checks `grouping` is not `null`.
    public RtcpCompoundPolicy {
        Objects.requireNonNull(grouping, "grouping cannot be null");
    }

    /// {@return the RFC 3550 grouping: one compound packet per report, feedback in compound or reduced-size packets
    /// as the [RtcpConfig] allows}
    public static RtcpCompoundPolicy perSession() {
        return new RtcpCompoundPolicy(Grouping.SESSION, false);
    }

    /// {@return one compound packet per local source, each led by its sender report and followed by its own source
    /// description; feedback in compound or reduced-size packets as the [RtcpConfig] allows}
    public static RtcpCompoundPolicy perSource() {
        return new RtcpCompoundPolicy(Grouping.SOURCE, false);
    }

    /// {@return a copy of this policy whose generated feedback leaves standalone, one entry per packet, or not}
    ///
    /// @param standaloneFeedback whether the generated feedback leaves standalone
    public RtcpCompoundPolicy withStandaloneFeedback(boolean standaloneFeedback) {
        return new RtcpCompoundPolicy(grouping, standaloneFeedback);
    }
}
