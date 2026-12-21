package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.nio.ByteBuffer;

/// RTP and RTCP over one datagram path: plain packets go in and come out, and the transport protects them in between
/// or not.
///
/// [SrtpTransport] protects them with SRTP, keyed by DTLS-SRTP or SDES (`UDP/TLS/RTP/SAVPF`, `RTP/SAVP`); it is the
/// only one WebRTC allows. [PlainRtpTransport] carries them unprotected, for peers that offer only `RTP/AVP` or
/// `RTP/AVPF`, such as many SIP trunks. A [CustomRtpTransport] is the application's own: a path or a protection
/// Parley does not provide, held to the same buffer and threading contract.
///
/// RTP and RTCP share the path (`rtcp-mux`); a received packet whose second byte is 192 to 223 is RTCP, anything else
/// RTP. Reduced-size RTCP (a compound packet that does not start with a sender or receiver report) is accepted as
/// any other RTCP.
///
/// # Buffers
///
/// For [SrtpTransport], [#sendRtp(ByteBuffer)] and [#sendRtcp(ByteBuffer)] protect the packet in place when the
/// buffer, heap or direct, is writable and has at least [#protectionOverhead()] bytes of capacity after its limit,
/// overwriting the packet and the bytes after it; otherwise they protect a copy and leave the buffer untouched.
/// [PlainRtpTransport] never touches the buffer. The buffer's position and limit never change, and the caller may
/// reuse it once the call returns. Received packets are unprotected in the reader's buffer, heap or direct, unless it
/// is read-only. Receivers get a buffer positioned at the plain packet, valid only during the call.
///
/// # Threading
///
/// Receivers are called on the path's reader thread. Sends may come from any thread: [SrtpTransport] serializes
/// protection, hands the RTCP of each SSRC to the path in the order of its SRTCP indexes, and serializes the
/// unprotection of each received stream. RTP packets sent from several threads at once reach the path in the order
/// those threads reach it, so a caller that needs the packets of one SSRC in sequence order sends them from one
/// thread or orders the sends itself.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
/// @spec https://www.rfc-editor.org/rfc/rfc5506.html RFC 5506: Support for Reduced-Size Real-Time Transport Control Protocol (RTCP): Opportunities and Consequences
public sealed interface RtpTransport extends AutoCloseable permits SrtpTransport, PlainRtpTransport,
        CustomRtpTransport {
    /// Protects and sends one RTP packet.
    ///
    /// @param plainRtp the packet between position and limit
    /// @throws IllegalArgumentException                 if fewer than 12 bytes, an RTP fixed header, remain in
    ///                                                  `plainRtp`
    /// @throws java.nio.channels.ClosedChannelException if the transport is not keyed yet or is closed
    /// @throws IOException                              if protection or the path fails, including protection
    ///                                                  refused because the SRTP index of the packet was already
    ///                                                  used under keys that forbid it, or the keys are exhausted
    void sendRtp(ByteBuffer plainRtp) throws IOException;

    /// Protects and sends one RTP packet the caller keeps, as a retransmission history does: the buffer, heap or
    /// direct, writable or not, is left untouched. A writable heap buffer is protected straight from its array into
    /// the transport's own, with no copy of the plain packet; any other is protected from a copy.
    ///
    /// @param plainRtp the packet between position and limit
    /// @throws IllegalArgumentException                 if fewer than 12 bytes, an RTP fixed header, remain in
    ///                                                  `plainRtp`
    /// @throws java.nio.channels.ClosedChannelException if the transport is not keyed yet or is closed
    /// @throws IOException                              if protection or the path fails, as for
    ///                                                  [#sendRtp(ByteBuffer)]
    void sendRetainedRtp(ByteBuffer plainRtp) throws IOException;

    /// Protects and sends one compound RTCP packet.
    ///
    /// @param plainCompoundRtcp the compound packet between position and limit
    /// @throws IllegalArgumentException                 if fewer than 8 bytes, an RTCP header with its sender
    ///                                                  SSRC, remain in `plainCompoundRtcp`
    /// @throws java.nio.channels.ClosedChannelException if the transport is not keyed yet or is closed
    /// @throws IOException                              if protection or the path fails
    void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException;

    /// Sets the receiver of unprotected RTP packets, replacing the previous one.
    ///
    /// @param receiver the receiver
    void setRtpReceiver(PacketReceiver receiver);

    /// Sets the receiver of unprotected compound RTCP packets, replacing the previous one.
    ///
    /// @param receiver the receiver
    void setRtcpReceiver(PacketReceiver receiver);

    /// Retires a local SSRC for good: forgets the protection state this side keeps for sending on it, and refuses
    /// every later RTP packet of that SSRC and every RTCP packet it sends.
    ///
    /// The transport keeps the SRTP context of every SSRC it protected, which holds the rollover counter and, for
    /// the suites whose send replay protection is off, the record of the indexes used. Forgetting it while the SSRC
    /// could still send would restart that counter at zero and reuse keystream, so the SSRC is refused from then on
    /// instead. An [com.github.auties00.parley.rtp.session.RtpSession] retires the SSRC a collision made a stream
    /// leave, once its BYE is sent, so a peer that keeps colliding cannot make the transport grow.
    ///
    /// @param ssrc the SSRC, an unsigned 32-bit value
    /// @throws IllegalArgumentException if `ssrc` is outside `0` to `2^32 - 1`
    void retireSendSource(long ssrc);

    /// {@return the spare bytes a buffer needs after its limit for [#sendRtp(ByteBuffer)] and
    /// [#sendRtcp(ByteBuffer)] to protect it in place: the largest of the RTP and RTCP expansions}
    int protectionOverhead();

    /// {@return a snapshot of the counters}
    RtpTransportStatistics statistics();

    /// Stops the transport and wipes its keys, if it has any; the path underneath stays open. Calling this method again has no
    /// effect.
    @Override
    void close();
}
