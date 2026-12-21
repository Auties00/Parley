package com.github.auties00.parley.rtp.session;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Objects;

/// A clockless send stream of a session: RTP packets of any payload type on one SSRC, all with the timestamp of its
/// [RawStreamConfig], for data without a media clock.
///
/// It is created by [RtpSession#createRawStream(RawStreamConfig)] and removed by
/// [RtpSession#removeRawStream(RtpRawStream)], which announces its SSRC in a BYE. It is not one of the session's
/// [send streams][RtpSession#sendStreams()]: it sends no sender report and takes no part in A/V sync, bitrate
/// allocation, probing or padding (see [RawStreamConfig]). Its packets are not kept for retransmission, so a lost one
/// stays lost; an application that needs them delivered resends them itself.
///
/// The peer receives them on a stream bound by the SSRC, or, bypassing every receive stream and its reorder delay,
/// through [RtpSession#routeRaw(int, com.github.auties00.parley.net.PacketReceiver)] by payload type.
///
/// # Threading
///
/// Every method is thread-safe. Packets sent from one thread leave in the order sent; a send returns once the session's
/// scheduler took the packet, as [RtpSendStream#send(java.util.List, long, OutgoingPacketScheduler.Priority)] does.
public final class RtpRawStream {
    private final RtpSendStream stream;
    private final RawStreamConfig config;

    RtpRawStream(RtpSendStream stream, RawStreamConfig config) {
        this.stream = stream;
        this.config = config;
    }

    /// {@return the configuration the stream was created with}
    public RawStreamConfig config() {
        return config;
    }

    /// {@return the SSRC the stream sends on now: the configured one, unless a collision moved it}
    public long ssrc() {
        return stream.ssrc();
    }

    /// Sends one packet.
    ///
    /// @param payloadType the payload type, `0..127`
    /// @param payload     the payload between position and limit, copied into the packet; left unchanged
    /// @param marker      the marker bit
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if `payloadType` is out of range
    /// @throws IllegalStateException    if the session is closed
    public void send(int payloadType, ByteBuffer payload, boolean marker) throws IOException {
        Objects.requireNonNull(payload, "payload cannot be null");
        stream.sendRaw(payloadType, payload, marker, Map.of(), config.timestamp(), config.priority());
    }

    /// Sends one packet with header extension values, written with the ids of the configuration's extensions; a value
    /// whose URI is not negotiated is left out, and a constant extension replaces them all.
    ///
    /// @param payloadType the payload type, `0..127`
    /// @param payload     the payload between position and limit, copied into the packet; left unchanged
    /// @param marker      the marker bit
    /// @param extensions  the element values by URI, each between its position and limit
    /// @throws IOException              if the scheduler sends at once and the transport fails
    /// @throws IllegalArgumentException if `payloadType` is out of range or a value is longer than 255 bytes
    /// @throws IllegalStateException    if the session is closed
    public void send(int payloadType, ByteBuffer payload, boolean marker, Map<URI, ByteBuffer> extensions)
            throws IOException {
        Objects.requireNonNull(payload, "payload cannot be null");
        Objects.requireNonNull(extensions, "extensions cannot be null");
        stream.sendRaw(payloadType, payload, marker, extensions, config.timestamp(), config.priority());
    }

    /// {@return a snapshot of the stream's counters}
    public SendStreamStatistics statistics() {
        return stream.statistics();
    }

    /// {@return the send stream that carries the raw stream}
    RtpSendStream stream() {
        return stream;
    }

    @Override
    public String toString() {
        return "RtpRawStream[ssrc=" + ssrc() + ", timestamp=" + config.timestamp() + "]";
    }
}
