package com.github.auties00.parley.rtp.session;

import java.nio.ByteBuffer;

/// Adds RTCP packets of the application's own to a session's regular reports: vendor feedback sent every few
/// reports, an experimental congestion signal, or a control message a deployment without SDP exchanges periodically.
///
/// At each regular report the session asks every contributor how many bytes it adds this time
/// ([#encodedLength(long, long)]), reserves them, and later has the contributor write them in place
/// ([#writeTo(ByteBuffer, int, long)]) into the buffer the datagram leaves from, before SRTCP protects it, so a
/// contribution costs no copy. The write is told the SSRC the report is sent from, which the session may renumber
/// after a collision, so the contributor's packets name the sender the peer sees. A contributor returns `0` when it
/// has nothing to add, so one that contributes every fourth report keeps its own count or reads it from the report
/// count it is given.
///
/// The [#placement()] decides where the bytes go: appended to the report's compound packet, or sent after it as
/// standalone packets without a report before them.
///
/// {@snippet lang = java :
/// // Application-layer feedback with the identifier "HINT", every fourth report, sent like the session's own NACK,
/// // PLI and FIR: from the feedback sender SSRC the builder names, else from the SSRC of the report
/// final class Hints implements RtcpReportContributor {
///     private final long feedbackSenderSsrc;               // -1 when the builder names none
///
///     Hints(long feedbackSenderSsrc) {
///         this.feedbackSenderSsrc = feedbackSenderSsrc;
///     }
///
///     @Override
///     public int encodedLength(long nowNanos, long reportCount) {
///         return reportCount % 4 == 3 ? 16 : 0;
///     }
///
///     @Override
///     public void writeTo(ByteBuffer buffer, int offset, long senderSsrc) {
///         buffer.putInt(offset, 0x8F_CE_00_03);             // V=2, FMT=15, PT=206, length 3
///         buffer.putInt(offset + 4, (int) (feedbackSenderSsrc >= 0 ? feedbackSenderSsrc : senderSsrc));
///         buffer.putInt(offset + 8, 0);                     // no media source
///         buffer.putInt(offset + 12, RtcpCodecRegistry.identifier("HINT"));
///     }
/// }
///
/// RtpSession session(RtpTransport transport, long feedbackSenderSsrc) {
///     var builder = RtpSession.builder(transport).reportContributor(new Hints(feedbackSenderSsrc));
///     if (feedbackSenderSsrc >= 0) {
///         builder.feedbackSenderSsrc(feedbackSenderSsrc);
///     }
///     return builder.build();
/// }
/// }
///
/// # Threading
///
/// [#encodedLength(long, long)] is called on the thread that runs the session's timer while it holds the session's
/// lock; [#writeTo(ByteBuffer, int, long)] later on the same thread without the lock, before the datagram is sent. A
/// contributor must therefore be quick, must not block and must not call back into the session. One contributor is
/// called by one session at a time.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1 RFC 3550 section 6.1: RTCP Packet Format
/// @spec https://www.rfc-editor.org/rfc/rfc5506.html RFC 5506: Support for Reduced-Size Real-Time Transport Control Protocol (RTCP): Opportunities and Consequences
public interface RtcpReportContributor {
    /// Where a contributor's packets go.
    enum Placement {
        /// Appended to the regular compound packet, after its reports, source description and extended report;
        /// under [RtcpCompoundPolicy#perSource()], to the first compound packet of the report.
        COMPOUND,
        /// Sent after the regular compound packets, each RTCP packet the contributor writes in a datagram of its
        /// own, without a report before it.
        STANDALONE
    }

    /// {@return where the contributor's packets go}
    ///
    /// @implSpec The default implementation returns [Placement#COMPOUND]. The session reads the placement once,
    /// when it is built.
    default Placement placement() {
        return Placement.COMPOUND;
    }

    /// {@return the number of bytes the contributor adds to this report, a multiple of four, or `0` for none}
    ///
    /// @implSpec An implementation that returns a positive length writes exactly that many bytes, as one or more
    /// complete RTCP packets, when [#writeTo(ByteBuffer, int, long)] follows. The write may not follow: a report built
    /// before one of its sources left, or before the session closed, is dropped unsent. A length that is negative,
    /// not a multiple of four or more than [com.github.auties00.parley.rtp.rtcp.RtcpPacket#MAX_LENGTH], or an
    /// exception, skips the contributor for this report and is logged.
    ///
    /// @param nowNanos    the time of the report, in nanoseconds of the session's clock
    /// @param reportCount the number of regular reports the session built before this one, `0` for the first
    int encodedLength(long nowNanos, long reportCount);

    /// Writes the packets whose length [#encodedLength(long, long)] returned, at `offset` of `buffer`.
    ///
    /// @implSpec An implementation writes by absolute index, exactly the bytes from `offset` to `offset + length - 1`,
    /// as complete RTCP packets of version 2 whose length fields add up to the length; it does not move the buffer's
    /// position or limit and keeps no reference to the buffer. A write that breaks this, or throws, is logged and
    /// costs only the contributor's own packets: a [compound][Placement#COMPOUND] datagram leaves without them, with
    /// its reports, and a [standalone][Placement#STANDALONE] one is not sent. The other datagrams of the report, those
    /// of other contributors included, leave as they would have.
    ///
    /// @param buffer     the big-endian buffer the datagram is built in
    /// @param offset     the index of the first byte to write
    /// @param senderSsrc the SSRC the session sends its receiver and extended reports from, the sender SSRC a packet
    ///                   of the session's own would carry, an unsigned 32-bit value; it is the SSRC of the session's
    ///                   first send stream, or its local SSRC without one, as they were when the report was built. The
    ///                   session's own NACK, PLI and FIR come from it too, unless the builder names another SSRC for
    ///                   them ([RtpSession.Builder#feedbackSenderSsrc(long)]), the SSRC feedback a contributor
    ///                   writes then carries as well
    void writeTo(ByteBuffer buffer, int offset, long senderSsrc);
}
