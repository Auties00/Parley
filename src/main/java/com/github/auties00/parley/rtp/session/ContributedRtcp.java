package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.CustomRtcp;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;

import java.nio.BufferOverflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/// The packets one [RtcpReportContributor] adds to one regular report, reserved when the report is built and written
/// by the contributor when the datagram is encoded, so they travel through the session's compound packets like any
/// other packet.
final class ContributedRtcp implements CustomRtcp {
    /// The contributor that writes the packets.
    private final RtcpReportContributor contributor;

    /// The length the contributor reserved, a positive multiple of four.
    private final int length;

    /// Whether the packets leave standalone, each in a datagram of its own.
    private final boolean standalone;

    /// The SSRC the session sent the report from when it was built, which the contributor is told.
    private final long senderSsrc;

    /// Whether the contributor failed to write its packets, or wrote malformed ones; set by the thread that sends
    /// the report, which reads it after the send.
    private boolean failed;

    ContributedRtcp(RtcpReportContributor contributor, int length, boolean standalone, long senderSsrc) {
        this.contributor = contributor;
        this.length = length;
        this.standalone = standalone;
        this.senderSsrc = senderSsrc;
    }

    /// {@return whether the packets leave standalone, each in a datagram of its own}
    boolean standalone() {
        return standalone;
    }

    /// {@return whether the contributor failed to write its packets, or wrote malformed ones, so they did not leave}
    boolean failed() {
        return failed;
    }

    @Override
    public int encodedLength() {
        return length;
    }

    /// {@inheritDoc}
    ///
    /// @throws Failure if the contributor failed or wrote anything but complete RTCP packets of the reserved length
    @Override
    public int writeTo(ByteBuffer destination) {
        if (destination.remaining() < length) {
            throw new BufferOverflowException();
        }
        var offset = destination.position();
        var limit = destination.limit();
        var order = destination.order();
        destination.order(ByteOrder.BIG_ENDIAN);
        try {
            contributor.writeTo(destination, offset, senderSsrc);
        } catch (RuntimeException exception) {
            failed = true;
            throw new Failure(this, "the RTCP report contributor " + contributor + " failed", exception);
        } finally {
            destination.order(order);
            destination.limit(limit);
        }
        if (packets(destination, offset) < 0) {
            failed = true;
            throw new Failure(this, "the RTCP report contributor " + contributor
                    + " wrote malformed RTCP packets", null);
        }
        destination.position(offset + length);
        return length;
    }

    /// {@return the datagrams of a standalone contribution, one per RTCP packet, each with `tailroom` spare bytes}
    ///
    /// @throws Failure if the contributor failed or wrote malformed packets
    List<ByteBuffer> datagrams(int tailroom) {
        var buffer = ByteBuffer.allocate(length + tailroom);
        writeTo(buffer);
        buffer.flip();
        var count = packets(buffer, 0);
        if (count == 1) {
            return List.of(buffer);
        }
        var datagrams = new ArrayList<ByteBuffer>(count);
        var cursor = 0;
        while (cursor < length) {
            var packetLength = packetLength(buffer, cursor);
            var datagram = ByteBuffer.allocate(packetLength + tailroom);
            datagram.put(buffer.slice(cursor, packetLength)).flip();
            datagrams.add(datagram);
            cursor += packetLength;
        }
        return datagrams;
    }

    /// {@return the number of RTCP packets of version 2 that fill the reserved bytes from `offset` exactly, or `-1`
    /// when the bytes are not such packets}
    private int packets(ByteBuffer buffer, int offset) {
        var cursor = offset;
        var end = offset + length;
        var count = 0;
        while (cursor < end) {
            if (end - cursor < 4 || (buffer.get(cursor) & 0xC0) != 0x80) {
                return -1;
            }
            cursor += packetLength(buffer, cursor);
            count++;
        }
        return cursor == end ? count : -1;
    }

    /// {@return the length of the RTCP packet at `offset`, from its length field}
    private static int packetLength(ByteBuffer buffer, int offset) {
        return 4 * ((((buffer.get(offset + 2) & 0xFF) << 8 | buffer.get(offset + 3) & 0xFF)) + 1);
    }

    @Override
    public String toString() {
        return "ContributedRtcp[" + contributor + ", length=" + length + (standalone ? ", standalone]" : "]");
    }

    /// {@return the contribution of `contributor` to the report at `nowNanos`, sent from `senderSsrc`, or `null` when
    /// it adds nothing}
    ///
    /// @throws IllegalStateException if the contributor returned an invalid length
    static ContributedRtcp of(RtcpReportContributor contributor, boolean standalone, long nowNanos,
                              long reportCount, long senderSsrc) {
        var length = contributor.encodedLength(nowNanos, reportCount);
        if (length == 0) {
            return null;
        }
        if (length < 0 || length % 4 != 0 || length > RtcpPacket.MAX_LENGTH) {
            throw new IllegalStateException("the RTCP report contributor " + contributor
                    + " reserved an invalid length: " + length);
        }
        return new ContributedRtcp(contributor, length, standalone, senderSsrc);
    }

    /// A contributor that failed to write its packets, or wrote malformed ones: the session drops that contribution
    /// from the datagram, which leaves without it, rather than the datagram's reports or other contributions.
    static final class Failure extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        /// The contribution that failed.
        private final transient ContributedRtcp contribution;

        Failure(ContributedRtcp contribution, String message, Throwable cause) {
            super(message, cause);
            this.contribution = contribution;
        }

        /// {@return the contribution that failed}
        ContributedRtcp contribution() {
            return contribution;
        }
    }
}
