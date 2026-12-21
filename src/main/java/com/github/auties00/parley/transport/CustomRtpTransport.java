package com.github.auties00.parley.transport;

/// An [RtpTransport] the application implements, so an
/// [com.github.auties00.parley.rtp.session.RtpSession] runs over a path and a protection Parley does not provide: RTP
/// tunnelled through a data channel, a relay or an application protocol, a second SRTP layer, an external crypto
/// engine, a hardware offload, or an in-memory pipe for simulation.
///
/// The session calls the transport for every packet it sends and receives, so an implementation is on the hot path:
/// it allocates nothing per packet it can avoid, and protects in place when the buffer allows, as the contract below
/// lets it. [SrtpTransport] and [PlainRtpTransport] keep the same contract.
///
/// {@snippet lang = java :
/// final class TunnelTransport implements CustomRtpTransport {
///     public void sendRtp(ByteBuffer plainRtp) throws IOException { tunnel.send(RTP, plainRtp); }
///     public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException { tunnel.send(RTP, plainRtp); }
///     public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException { tunnel.send(RTCP, plainCompoundRtcp); }
///     public void setRtpReceiver(PacketReceiver receiver) { rtpReceiver = receiver; }
///     public void setRtcpReceiver(PacketReceiver receiver) { rtcpReceiver = receiver; }
///     public void retireSendSource(long ssrc) { }
///     public int protectionOverhead() { return 0; }
///     public RtpTransportStatistics statistics() { return counters.snapshot(); }
///     public void close() { }
/// }
///
/// RtpSession session = RtpSession.builder(new TunnelTransport()).build();
/// }
///
/// @implSpec An implementation keeps the contract the session relies on:
///
/// - **Protection in place.** [#sendRtp(java.nio.ByteBuffer)] and [#sendRtcp(java.nio.ByteBuffer)] may overwrite the
///   packet and up to [#protectionOverhead()] bytes after its limit, and only when the buffer is writable; they never
///   change the buffer's position or limit, and never touch a read-only buffer, which they protect from a copy. The
///   session gives every buffer it owns that much spare capacity.
/// - **Retained packets.** [#sendRetainedRtp(java.nio.ByteBuffer)] leaves the buffer's bytes, position and limit
///   exactly as they were: the session keeps the packet in its retransmission history and sends it again.
/// - **No retention after return.** A send keeps no reference to the buffer once it returns, since the caller reuses
///   it; a transport that sends later copies the packet first.
/// - **Overhead.** [#protectionOverhead()] returns the same value for the transport's lifetime, at least the largest
///   number of bytes protection appends to an RTP or RTCP packet (`0` when it appends none), without blocking: the
///   session reads it for every buffer it sizes.
/// - **Receive.** Each receiver is called with one plain packet per call, the buffer positioned at its first byte
///   and valid only during the call, on the transport's reader threads, never on a thread inside one of the
///   session's sends; a packet whose second byte is in `192..223` goes to the RTCP receiver and every other to the
///   RTP receiver (RFC 5761). The packets of one SSRC reach the receiver in the order the transport received them. A
///   receiver may modify the buffer, and a receiver set while packets arrive takes the packets after it.
/// - **Retirement.** After [#retireSendSource(long)] the transport refuses every RTP packet of that SSRC, and every
///   RTCP packet it sends, with an [java.io.IOException], if reusing the SSRC could reuse protection state such as a
///   keystream; a transport that keeps no such state may accept them.
/// - **Threading.** Sends may come from several threads at once; [#close()] may race them, and a send after it
///   throws [java.nio.channels.ClosedChannelException].
///
/// Parley's own tests hold [SrtpTransport], [PlainRtpTransport] and an application-style implementation to these
/// rules with one conformance suite, which an implementation can mirror.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
public non-sealed interface CustomRtpTransport extends RtpTransport {
}
