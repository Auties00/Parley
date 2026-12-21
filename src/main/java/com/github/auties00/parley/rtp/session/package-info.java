/// Provides RTP sessions: [RtpSession], the send and receive streams of one BUNDLE group over one SRTP transport, with
/// their RTCP, feedback and repair machinery.
///
/// - [RtpSendStream] turns payloads into packets, keeps the retransmission history that serves NACKs (as RTX or
///   plain resends), adds RED or FEC, and reports PLI and FIR requests.
/// - [RtpReceiveStream] unwraps RTX, decodes RED and FEC, orders packets, keeps the RFC 3550 reception statistics,
///   NACKs gaps and falls back to key frame requests.
/// - [RtpDemuxer] routes incoming packets by MID, RID, SSRC and payload type as RFC 8843 prescribes; streams nobody
///   claims are reported as [UnsignaledStream]s.
/// - [OutgoingPacketScheduler] and [TransportFeedbackObserver] are the hooks a congestion controller plugs into: the
///   pacer, and the observer of sent packets and feedback.
/// - [RtpStreamRewriter] keeps one output stream continuous across the simulcast switches of an SFU.
/// - [SendTimeStamper] writes an element of each packet as it leaves, as the session does for the transport-wide
///   sequence number and the absolute send time.
/// - [RtpRawStream] ([RawStreamConfig]) sends clockless data, such as application metadata, on an SSRC of its own,
///   and [RtpSession#routeRaw(int, com.github.auties00.parley.net.PacketReceiver)] receives it ahead of every
///   receive stream.
/// - [RtcpConfig] shapes the session's RTCP: an [RtcpIntervalPolicy] times the regular reports, an
///   [RtcpCompoundPolicy] groups reports and feedback into datagrams, and [RtcpReportContributor]s add packets of the
///   application's own to each report.
/// - [FrameTransform] changes the media bytes in place within declared room, on whole frames or on each payload, as
///   end-to-end encryption does.
/// - Loss recovery is tuned by policy records: [NackPolicy] (how a receive stream asks for missing packets),
///   [KeyFrameEscalationPolicy] (when it asks for a key frame instead) and [RetransmissionPolicy] (how a send stream
///   keeps and resends packets). A [FecScheme] of the application's own ([FecConfig.Custom]) protects a stream on a
///   repair SSRC of its own, and a [RedundancySelector] chooses which earlier frames a RED packet repeats.
///
/// Nothing here needs SDP: streams bind by SSRC alone ([ReceiveStreamConfig#bySsrc(long, int, int)],
/// [SendStreamConfig#bySsrc(long, int, int)]), and a session runs over any `RtpTransport`, the application's own
/// included.
///
/// Statistics are immutable snapshots ([SendStreamStatistics], [ReceiveStreamStatistics]). A local SSRC that changes
/// after a collision is reported as an [SsrcChange], and a [CollisionPolicy] decides whether a collision changes one;
/// every packet that left reaches the congestion controller as a [SentPacket].
///
/// Unless otherwise noted, passing `null` to a method or constructor of a type in this package throws
/// [NullPointerException].
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
/// @spec https://www.rfc-editor.org/rfc/rfc8843.html RFC 8843: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8853.html RFC 8853: Using Simulcast in Session Description Protocol (SDP) and RTP Sessions
package com.github.auties00.parley.rtp.session;
