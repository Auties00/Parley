package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;

import java.util.Objects;
import java.util.Optional;

/// A local track that forwards RTP packets received from another peer without decoding them, the building block of
/// an SFU: the packets of a [RemoteTrack] in [RemoteTrackMode#RAW_PACKETS] mode go out on every sender this track is
/// attached to. It takes packets only: frames written into the same RTP stream would collide with the sequence numbers
/// and timestamps its senders rewrite, so it has no frame `write` of a [LocalEncodedTrack].
///
/// Each sender keeps its own RTP stream: the packet's payload is sent unchanged, while its SSRC, sequence number and
/// timestamp are rewritten into the sender's spaces (continuous when the forwarded source changes, as on a simulcast
/// layer switch), its payload type is mapped to the type the sender negotiated for the same codec (name, clock
/// rate, channels and profile), and its header extensions are renumbered to the sender's ids by URI; extensions the
/// sender did not negotiate are dropped, as is the publisher's video layers allocation, which describes the
/// publisher's simulcast streams, and the sender adds its own transport-wide sequence numbers and send times.
/// A packet whose codec the sender did not negotiate, or whose payload type the publisher did not negotiate (one
/// still in flight after a renegotiation changed the codecs, or one the publisher never offered), is not sent: its
/// sequence number is closed and it counts in [#framesDropped()]. Retransmission, FEC and pacing are the sender's.
///
/// {@snippet lang = java :
/// var forwarded = LocalTrack.forwarded("relay-" + remote.id(), remote.kind());
/// subscriber.addTrack(forwarded, "stream-1");
/// try (var packets = remote.packets()) {
///     for (var packet : packets) {
///         if (packet.rid().filter(selectedLayer::equals).isPresent()) {
///             forwarded.write(packet);
///         }
///     }
/// }
/// }
///
/// An SFU that thins the stream to the layers a subscriber can take (the lower temporal layers of a VP8, VP9 or AV1
/// stream, or the lower spatial layers of a VP9 or AV1 stream on one SSRC) passes every packet it leaves out to
/// [#drop(RemoteTrack.Packet)] instead of skipping it: each sender then closes the packet's sequence number, and a
/// VP8 packet's picture id, so the subscriber sees no gap to NACK (the sender never held the packet, so it could not
/// resend it) and no lost picture to wait for. VP9 picture ids and AV1 frame numbers keep their gaps, which their
/// receivers expect, since references are id differences. A packet dropped once must be dropped again whenever it
/// is seen again. The numbers the publisher spent on FEC or padding, which the receiver consumed, reach the reader as
/// packets without [media][RemoteTrack.Packet#media()]; writing or dropping them closes them the same way, so an SFU
/// passes every item of [RemoteTrack#packets()] of the layer it forwards to one of the two.
///
/// Here `selectedLayer` is one of the publisher's simulcast layers, which [RtpReceiver#rids()] lists; a packet's RTP
/// stream id is an `Optional`, so the comparison goes through it.
///
/// Every media packet written counts in [#framesWritten()], and one written while no sender is negotiated is dropped
/// and counted in [#framesDropped()] too, so the two give the share forwarding loses. A packet without media, which
/// only carries a sequence number the publisher spent on FEC or padding, is closed and counted in neither. When the
/// subscriber
/// needs a key frame (it joined, or the forwarded layer changes), the track raises
/// [LocalTrackEvent.KeyFrameRequested]; the SFU passes it on with [RtpReceiver#requestKeyFrame(String)] for the
/// layer it forwards, or with [RtpReceiver#requestKeyFrame()] when the publisher sends no simulcast.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
public final class LocalForwardedTrack extends LocalTrack {
    /// Creates the track.
    LocalForwardedTrack(String id, MediaKind kind) {
        super(id, kind);
    }

    /// Forwards a packet received by a [RemoteTrack], mapping its payload type and header extensions by the codec
    /// and extension map it carries.
    ///
    /// On a simulcast sender, the packet's RTP stream id selects the layer it goes out on; a packet without one, or
    /// whose layer the sender lacks, goes to the first layer. A packet without [media][RemoteTrack.Packet#media()]
    /// is not sent: its sequence number is closed, as [#drop(RemoteTrack.Packet)] does, and it is not counted in
    /// [#framesWritten()]. A packet with media but without a [codec][RemoteTrack.Packet#codec()], whose payload
    /// type the receiver did not negotiate, is not sent either: its sequence number is closed and it counts in
    /// [#framesWritten()] and [#framesDropped()].
    ///
    /// @param packet the packet; the track reads it and does not keep it
    /// @throws IllegalStateException if the track has ended
    public void write(RemoteTrack.Packet packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        if (!packet.media()) {
            drop(packet);
            return;
        }
        forward(new FrameSink.Forwarded(packet.packet(), packet.rid(), FrameSink.PayloadType.of(packet.codec()),
                Optional.of(packet.extensions())));
    }

    /// Forwards a packet whose payload type and header extension ids are already those the senders negotiated, as
    /// when the application built it, on the first layer of each sender; a sender that did not negotiate its
    /// payload type does not send it.
    ///
    /// @param packet the packet; the track reads it and does not keep it
    /// @throws IllegalStateException if the track has ended
    public void write(RtpPacket packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        forward(new FrameSink.Forwarded(packet, Optional.empty(), FrameSink.PayloadType.SENDER_NUMBERING,
                Optional.empty()));
    }

    /// Forwards a packet whose payload type and header extension ids are already those the senders negotiated, as
    /// when the application built it, on the simulcast layer named `rid`; a sender that did not negotiate its
    /// payload type does not send it.
    ///
    /// @param packet the packet; the track reads it and does not keep it
    /// @param rid    the RTP stream id of the layer to send it on
    /// @throws IllegalStateException if the track has ended
    public void write(RtpPacket packet, String rid) {
        Objects.requireNonNull(packet, "packet cannot be null");
        Objects.requireNonNull(rid, "rid cannot be null");
        forward(new FrameSink.Forwarded(packet, Optional.of(rid), FrameSink.PayloadType.SENDER_NUMBERING,
                Optional.empty()));
    }

    /// Leaves out a packet received by a [RemoteTrack] that the track would otherwise forward, closing its sequence
    /// number (and the picture id of a VP8 packet) on every sender, on the layer [#write(RemoteTrack.Packet)] would
    /// pick.
    ///
    /// A packet of a source a sender is not forwarding needs nothing; a packet older than one already forwarded or
    /// dropped from its source leaves its gap. The packet is not counted in [#framesDropped()].
    ///
    /// @param packet the packet; the track reads it and does not keep it
    /// @throws IllegalStateException if the track has ended
    /// @spec https://www.rfc-editor.org/rfc/rfc7667.html#section-3.7 RFC 7667 section 3.7: Selective Forwarding Middlebox
    public void drop(RemoteTrack.Packet packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        dropForwarded(new FrameSink.Forwarded(packet.packet(), packet.rid(), FrameSink.PayloadType.of(packet.codec()),
                Optional.of(packet.extensions())));
    }

    /// Leaves out a packet whose payload type is already the one the senders negotiated, on the first layer of each
    /// sender, as [#drop(RemoteTrack.Packet)] does.
    ///
    /// @param packet the packet; the track reads it and does not keep it
    /// @throws IllegalStateException if the track has ended
    public void drop(RtpPacket packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        dropForwarded(new FrameSink.Forwarded(packet, Optional.empty(), FrameSink.PayloadType.SENDER_NUMBERING,
                Optional.empty()));
    }

    /// Leaves out a packet whose payload type is already the one the senders negotiated, on the simulcast layer
    /// named `rid`, as [#drop(RemoteTrack.Packet)] does.
    ///
    /// @param packet the packet; the track reads it and does not keep it
    /// @param rid    the RTP stream id of the layer it would have gone out on
    /// @throws IllegalStateException if the track has ended
    public void drop(RtpPacket packet, String rid) {
        Objects.requireNonNull(packet, "packet cannot be null");
        Objects.requireNonNull(rid, "rid cannot be null");
        dropForwarded(new FrameSink.Forwarded(packet, Optional.of(rid), FrameSink.PayloadType.SENDER_NUMBERING,
                Optional.empty()));
    }
}
