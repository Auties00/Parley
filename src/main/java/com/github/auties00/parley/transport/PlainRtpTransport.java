package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongConsumer;

/// Unprotected RTP and RTCP over one datagram path, the `RTP/AVP` and `RTP/AVPF` profiles of peers that offer no
/// SRTP, such as many SIP trunks carrying G.711.
///
/// Packets are sent and received as they are: nothing encrypts or authenticates them, so anyone on the path can read,
/// alter or inject media. WebRTC forbids this profile (RFC 8827 section 6.5); use it only where the peer offers
/// nothing else and the network between the two is trusted. Its [statistics][#statistics()] report no suite and no
/// authentication or replay failures.
///
/// # Buffers
///
/// A send never changes the caller's buffer, its bytes, position or limit, so [#sendRtp(ByteBuffer)] and
/// [#sendRetainedRtp(ByteBuffer)] behave alike and [#protectionOverhead()] is `0`. A receiver gets a writable buffer
/// positioned at the packet, at index 0, valid only during the call: the reader's buffer itself, or a copy when the
/// reader handed out a read-only view.
///
/// # Threading
///
/// Every method may be called from any thread. A send goes straight to the path, so packets sent from several
/// threads at once reach it in no defined order. Receivers are called on the path's reader thread.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
/// @spec https://www.rfc-editor.org/rfc/rfc8827.html RFC 8827: WebRTC Security Architecture
public final class PlainRtpTransport implements RtpTransport {
    private static final System.Logger LOGGER = ContextLogger.of(PlainRtpTransport.class);

    /// The RTP header length below which a packet is malformed.
    private static final int MIN_RTP_LENGTH = 12;

    /// The RTCP header length below which a packet is malformed.
    private static final int MIN_RTCP_LENGTH = 8;

    /// A receiver that drops everything.
    private static final PacketReceiver DISCARD = (packet, arrivalNanos) -> {
    };

    /// An observer of received packets that does nothing.
    private static final LongConsumer NO_OBSERVER = _ -> {
    };

    /// The path packets are sent on and received from.
    private final DatagramTransport path;

    /// The receiver of RTP.
    private volatile PacketReceiver rtpReceiver = DISCARD;

    /// The receiver of RTCP.
    private volatile PacketReceiver rtcpReceiver = DISCARD;

    /// Told the arrival time of every well-formed packet, before its receiver.
    private volatile LongConsumer packetObserver = NO_OBSERVER;

    /// The SSRCs retired by [#retireSendSource(long)], sorted; replaced as a whole under [#retireLock].
    private volatile long[] retiredSources = new long[0];

    /// Serializes the replacement of [#retiredSources].
    private final Object retireLock = new Object();

    /// Whether [#close()] ran.
    private volatile boolean closed;

    /// The RTP packets sent.
    private final LongAdder rtpPacketsSent = new LongAdder();

    /// The RTP bytes sent.
    private final LongAdder rtpBytesSent = new LongAdder();

    /// The RTCP packets sent.
    private final LongAdder rtcpPacketsSent = new LongAdder();

    /// The RTCP bytes sent.
    private final LongAdder rtcpBytesSent = new LongAdder();

    /// The RTP packets received.
    private final LongAdder rtpPacketsReceived = new LongAdder();

    /// The RTP bytes received.
    private final LongAdder rtpBytesReceived = new LongAdder();

    /// The RTCP packets received.
    private final LongAdder rtcpPacketsReceived = new LongAdder();

    /// The RTCP bytes received.
    private final LongAdder rtcpBytesReceived = new LongAdder();

    /// The packets dropped as too short or too long.
    private final LongAdder malformedPackets = new LongAdder();

    /// The packets received after [#close()], as [RtpTransportStatistics#unkeyedPackets()] counts them.
    private final LongAdder unkeyedPackets = new LongAdder();

    /// Creates a transport.
    private PlainRtpTransport(DatagramTransport path) {
        this.path = path;
    }

    /// {@return a transport carrying unprotected RTP and RTCP over `path`}
    ///
    /// The transport becomes the receiver of `path` at once. Closing the transport leaves `path` open: its owner
    /// closes it.
    ///
    /// @param path the path to the peer
    public static PlainRtpTransport over(DatagramTransport path) {
        Objects.requireNonNull(path, "path cannot be null");
        var transport = new PlainRtpTransport(path);
        path.setReceiver(transport::onPacket);
        return transport;
    }

    /// {@inheritDoc}
    ///
    /// The packet is sent as it is.
    ///
    /// @throws IllegalArgumentException if fewer than 12 bytes remain in `plainRtp`
    /// @throws ClosedChannelException   if the transport is closed
    /// @throws IOException              if the SSRC was retired or the path fails
    @Override
    public void sendRtp(ByteBuffer plainRtp) throws IOException {
        send(plainRtp, false);
    }

    /// {@inheritDoc}
    ///
    /// The packet is sent as it is, exactly as [#sendRtp(ByteBuffer)] sends it.
    ///
    /// @throws IllegalArgumentException if fewer than 12 bytes remain in `plainRtp`
    /// @throws ClosedChannelException   if the transport is closed
    /// @throws IOException              if the SSRC was retired or the path fails
    @Override
    public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
        send(plainRtp, false);
    }

    /// {@inheritDoc}
    ///
    /// The packet is sent as it is.
    ///
    /// @throws IllegalArgumentException if fewer than 8 bytes remain in `plainCompoundRtcp`
    /// @throws ClosedChannelException   if the transport is closed
    /// @throws IOException              if the SSRC was retired or the path fails
    @Override
    public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
        send(plainCompoundRtcp, true);
    }

    @Override
    public void setRtpReceiver(PacketReceiver receiver) {
        this.rtpReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    @Override
    public void setRtcpReceiver(PacketReceiver receiver) {
        this.rtcpReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    /// Sets the observer of received packets, which [#setRtpReceiver(PacketReceiver)] and
    /// [#setRtcpReceiver(PacketReceiver)] do not replace.
    ///
    /// @param observer told each well-formed packet's arrival time, on the delivering thread, before the receiver;
    ///                 nothing proves the packet's origin
    void setPacketObserver(LongConsumer observer) {
        this.packetObserver = Objects.requireNonNull(observer, "observer cannot be null");
    }

    /// {@inheritDoc}
    ///
    /// The transport keeps no state per SSRC, so a retired SSRC costs one number.
    @Override
    public void retireSendSource(long ssrc) {
        if (ssrc < 0 || ssrc > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("not an SSRC: " + ssrc);
        }
        synchronized (retireLock) {
            var current = retiredSources;
            var slot = Arrays.binarySearch(current, ssrc);
            if (slot >= 0) {
                return;
            }
            var insertion = -slot - 1;
            var grown = new long[current.length + 1];
            System.arraycopy(current, 0, grown, 0, insertion);
            grown[insertion] = ssrc;
            System.arraycopy(current, insertion, grown, insertion + 1, current.length - insertion);
            retiredSources = grown;
        }
    }

    /// {@return `0`: packets are sent as they are}
    @Override
    public int protectionOverhead() {
        return 0;
    }

    /// {@inheritDoc}
    ///
    /// The suite is always absent, the authentication and replay counters always `0` and the unkeyed counter counts
    /// the packets received after [#close()]; byte counts are of the packets as sent and received.
    @Override
    public RtpTransportStatistics statistics() {
        return new RtpTransportStatistics(Optional.empty(), rtpPacketsSent.sum(), rtpBytesSent.sum(),
                rtcpPacketsSent.sum(), rtcpBytesSent.sum(), rtpPacketsReceived.sum(), rtpBytesReceived.sum(),
                rtcpPacketsReceived.sum(), rtcpBytesReceived.sum(), 0, 0, malformedPackets.sum(), unkeyedPackets.sum());
    }

    /// {@return whether [#close()] ran}
    boolean isClosed() {
        return closed;
    }

    /// {@inheritDoc}
    ///
    /// Leaves the path open, and delivers no packet once it returns, except one already being delivered.
    @Override
    public void close() {
        closed = true;
    }

    /// Sends one packet as it is, through a view, so the caller's buffer keeps its position and limit.
    private void send(ByteBuffer packet, boolean rtcp) throws IOException {
        var length = packet.remaining();
        if (length < (rtcp ? MIN_RTCP_LENGTH : MIN_RTP_LENGTH)) {
            throw new IllegalArgumentException("packet of " + length + " bytes is too short");
        }
        if (closed) {
            throw new ClosedChannelException();
        }
        var retired = retiredSources;
        if (retired.length != 0) {
            var ssrc = SrtpSendIndexGuard.networkInt(packet, packet.position() + (rtcp ? 4 : 8));
            if (Arrays.binarySearch(retired, ssrc) >= 0) {
                throw new IOException("SSRC " + ssrc + " was retired and sends nothing more");
            }
        }
        path.send(packet.duplicate());
        if (rtcp) {
            rtcpPacketsSent.increment();
            rtcpBytesSent.add(length);
        } else {
            rtpPacketsSent.increment();
            rtpBytesSent.add(length);
        }
    }

    /// Hands one received packet to its receiver.
    private void onPacket(ByteBuffer packet, long arrivalNanos) {
        if (closed) {
            unkeyedPackets.increment();
            return;
        }
        var length = packet.remaining();
        var rtcp = length >= 2 && SrtpTransport.isRtcp(packet.get(packet.position() + 1) & 0xFF);
        if (length < (rtcp ? MIN_RTCP_LENGTH : MIN_RTP_LENGTH)
                || length > SrtpOptions.DEFAULT_MAX_RECEIVED_PACKET_LENGTH
                || (packet.get(packet.position()) & 0xC0) != 0x80
                || !(rtcp ? isWellFormedRtcp(packet, length) : isWellFormedRtp(packet, length))) {
            malformedPackets.increment();
            return;
        }
        var view = packet.isReadOnly() ? ByteBuffer.allocate(length).put(0, packet, packet.position(), length)
                : packet.slice();
        if (rtcp) {
            rtcpPacketsReceived.increment();
            rtcpBytesReceived.add(length);
        } else {
            rtpPacketsReceived.increment();
            rtpBytesReceived.add(length);
        }
        var receiver = rtcp ? rtcpReceiver : rtpReceiver;
        try {
            packetObserver.accept(arrivalNanos);
            receiver.receive(view, arrivalNanos);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "an RTP receiver failed", exception);
            }
        }
    }

    /// {@return whether the fixed header, the CSRC list and the header extension of an RTP packet of at least
    /// [#MIN_RTP_LENGTH] bytes fit in its `length` bytes and, with the padding bit set, its last octet holds a padding
    /// count of at least one that does not exceed the bytes after the header}
    private static boolean isWellFormedRtp(ByteBuffer packet, int length) {
        var start = packet.position();
        var first = packet.get(start) & 0xFF;
        var headerLength = MIN_RTP_LENGTH + 4 * (first & 0x0F);
        if ((first & 0x10) != 0) {
            if (headerLength + 4 > length) {
                return false;
            }
            headerLength += 4 + 4 * SrtpSendIndexGuard.networkShort(packet, start + headerLength + 2);
        }
        if (headerLength > length) {
            return false;
        }
        if ((first & 0x20) == 0) {
            return true;
        }
        var padding = packet.get(start + length - 1) & 0xFF;
        return padding != 0 && padding <= length - headerLength;
    }

    /// {@return whether each packet of a compound RTCP packet of at least [#MIN_RTCP_LENGTH] bytes is version 2 and
    /// its length field ends it within the `length` bytes, the last one at their end}
    private static boolean isWellFormedRtcp(ByteBuffer packet, int length) {
        var start = packet.position();
        var offset = 0;
        while (offset < length) {
            if (length - offset < 4 || (packet.get(start + offset) & 0xC0) != 0x80) {
                return false;
            }
            offset += 4 * (SrtpSendIndexGuard.networkShort(packet, start + offset + 2) + 1);
        }
        return offset == length;
    }
}
