package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongFunction;

/// Delivers the packets of one receive stream to a [RemoteTrack] in [RemoteTrackMode#RAW_PACKETS] mode: each RTP
/// packet as it arrives, and each sequence number the stream spent on FEC or padding as a header-only packet.
///
/// The codec of every payload type and whether it carries media are worked out once, when the delivery is created
/// from the negotiated codecs, so a packet costs two array reads rather than a map lookup and the parsing of its
/// codec's media type: this is the path an SFU receives every publisher on, so the cost scales with its fan-in.
///
/// The stream delivers its packets and empty sequence numbers one at a time, so only one thread runs a delivery at
/// a time; the payload type and SSRC it records are read by the statistics on other threads.
final class RawPacketDelivery {
    /// The number of RTP payload types, the values of the header's 7-bit field.
    private static final int PAYLOAD_TYPES = 128;

    /// The receiver whose track the packets reach and whose sources they update.
    private final RtpReceiver receiver;
    /// The track the packets reach.
    private final RemoteTrack track;
    /// The layer the stream receives, or an empty optional for an unlayered stream.
    private final Optional<String> rid;
    /// The header extension ids negotiated on the receiving section, mapped to their URIs; unmodifiable.
    private final Map<Integer, URI> extensions;
    /// The id of the client-to-mixer audio level extension, or `-1`.
    private final int audioLevelId;
    /// The id of the mixer-to-client audio level extension, or `-1`.
    private final int csrcLevelId;
    /// The id of the video layers allocation extension, or `-1`.
    private final int layersAllocationId;
    /// The payload type of the last packet delivered, which the statistics name.
    private final AtomicInteger payloadType;
    /// The media SSRC of the packets delivered, followed for the inbound statistics.
    private final TransportBackend.SourceTracker source;
    /// The connection's clock, which stamps each packet's arrival.
    private final MonotonicClock clock;
    /// The codec of each payload type, an empty optional for one the section did not negotiate.
    private final Optional<Codec>[] codecs;
    /// Whether each payload type carries media, as [CodecCatalog#carriesMedia(Codec)] decides.
    private final boolean[] media;
    /// The counters a change of SSRC keeps: a raw track has no jitter buffer, so only the decoder's.
    private final LongFunction<StatsMapper.InboundBaseline> snapshot;
    /// The SSRC of the last packet delivered, the signaled SSRC before any, or `-1` when none is known.
    private final AtomicLong mediaSsrc;
    /// The payload type of the media the stream last delivered, the first codec's before any, which the header-only
    /// packets carry.
    private final AtomicInteger mediaPayloadType;

    /// Creates the delivery of a stream.
    ///
    /// @param codecs           the negotiated codecs by payload type, telephone events included; a payload type
    ///                         outside `0` to `127` is ignored, since no RTP packet carries it
    /// @param signaledSsrc     the SSRC the section signaled for the layer, or an empty optional
    /// @param firstPayloadType the payload type of the section's first codec
    @SuppressWarnings({"unchecked", "rawtypes"})
    RawPacketDelivery(RtpReceiver receiver, Optional<String> rid, Map<Integer, Codec> codecs,
                      Map<Integer, URI> extensions, int audioLevelId, int csrcLevelId, int layersAllocationId,
                      AtomicInteger payloadType, TransportBackend.SourceTracker source, MonotonicClock clock,
                      OptionalLong signaledSsrc, int firstPayloadType) {
        this.receiver = receiver;
        this.track = receiver.track();
        this.rid = rid;
        this.extensions = Map.copyOf(extensions);
        this.audioLevelId = audioLevelId;
        this.csrcLevelId = csrcLevelId;
        this.layersAllocationId = layersAllocationId;
        this.payloadType = payloadType;
        this.source = source;
        this.clock = clock;
        this.codecs = new Optional[PAYLOAD_TYPES];
        this.media = new boolean[PAYLOAD_TYPES];
        Arrays.fill(this.codecs, Optional.empty());
        codecs.forEach((type, codec) -> {
            if (type >= 0 && type < PAYLOAD_TYPES) {
                this.codecs[type] = Optional.of(codec);
                this.media[type] = CodecCatalog.carriesMedia(codec);
            }
        });
        this.snapshot = ssrc -> new StatsMapper.InboundBaseline(ssrc, Optional.empty(), Optional.empty(),
                track.decoderStatistics(), 0);
        this.mediaSsrc = new AtomicLong(signaledSsrc.orElse(-1));
        this.mediaPayloadType = new AtomicInteger(firstPayloadType);
    }

    /// Delivers a received packet to the track, after recording its sources, with the RFC 6464 audio level of the
    /// sender and the RFC 6465 levels of the contributing sources when present, and its layers allocation.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6464.html RFC 6464: A Real-time Transport Protocol (RTP) Header Extension for Client-to-Mixer Audio Level Indication
    /// @spec https://www.rfc-editor.org/rfc/rfc6465.html RFC 6465: A Real-time Transport Protocol (RTP) Header Extension for Mixer-to-Client Audio Level Indication
    void packet(RtpPacket packet) {
        source.observe(packet.ssrc(), snapshot);
        receiver.recordPacket(packet, audioLevelId, csrcLevelId);
        receiver.recordLayersAllocation(packet, layersAllocationId);
        var type = packet.payloadType();
        payloadType.setOpaque(type);
        mediaSsrc.setOpaque(packet.ssrc());
        if (media[type]) {
            mediaPayloadType.setOpaque(type);
        }
        track.received();
        track.deliverPacket(new RemoteTrack.Packet(packet.copy(), rid, clock.nanos(), codecs[type], extensions,
                true));
    }

    /// Delivers a sequence number the stream spent on FEC or padding as a header-only packet of the media's SSRC
    /// and payload type, so a forwarder closes it on its senders instead of leaving a gap the subscriber would NACK
    /// and no sender could serve; nothing is delivered before the media's SSRC is known.
    void emptySequence(int sequence) {
        var ssrc = mediaSsrc.getOpaque();
        if (ssrc >= 0) {
            var header = withoutMedia(ssrc, sequence, mediaPayloadType.getOpaque());
            track.deliverPacket(new RemoteTrack.Packet(header, rid, clock.nanos(), Optional.empty(), extensions,
                    false));
        }
    }

    /// {@return a header-only RTP packet standing for a sequence number of the stream `ssrc` that carried no media}
    private static RtpPacket withoutMedia(long ssrc, int sequence, int payloadType) {
        try {
            return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(RtpPacket.FIXED_HEADER_LENGTH))
                    .payloadType(payloadType).ssrc(ssrc).sequence(sequence).finish());
        } catch (RtpFormatException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
