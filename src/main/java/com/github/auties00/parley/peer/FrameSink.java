package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpPacket;

import java.net.URI;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/// The sending side of a sender, which a [LocalTrack] writes its frames and forwarded packets into.
interface FrameSink {
    /// A packet a [LocalForwardedTrack] forwards.
    ///
    /// @param packet       the packet; the sink reads it and does not keep it
    /// @param rid          the layer to send it on, or an empty optional for the first one
    /// @param payloadType  how its payload type maps to the sender's codecs
    /// @param extensions   the extension ids of the packet mapped to their URIs, or an empty optional when the ids
    ///                     are already in the sender's numbering
    /// @param descriptor   the parse of the packet's dependency descriptor, shared by every sender it goes to
    record Forwarded(RtpPacket packet, Optional<String> rid, PayloadType payloadType,
                     Optional<Map<Integer, URI>> extensions, DependencyDescriptorParse descriptor) {
        public Forwarded {
            Objects.requireNonNull(packet);
            Objects.requireNonNull(rid);
            Objects.requireNonNull(payloadType);
            Objects.requireNonNull(extensions);
            Objects.requireNonNull(descriptor);
        }

        /// Creates a forwarded packet whose dependency descriptor no sender parsed yet.
        public Forwarded(RtpPacket packet, Optional<String> rid, PayloadType payloadType,
                         Optional<Map<Integer, URI>> extensions) {
            this(packet, rid, payloadType, extensions, new DependencyDescriptorParse());
        }
    }

    /// What the payload type of a forwarded packet names, and so how a sender finds the codec it goes out as.
    sealed interface PayloadType {
        /// The payload type the application wrote, already in the sender's numbering.
        PayloadType SENDER_NUMBERING = new SenderNumbering();
        /// A payload type the publisher did not negotiate: no sender sends the packet, since RFC 3550 receivers
        /// ignore a payload type they do not understand and nothing tells which codec it is.
        ///
        /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
        PayloadType UNNEGOTIATED = new Unnegotiated();

        /// {@return the origin of a packet a [RemoteTrack] received: the publisher's codec, or [#UNNEGOTIATED] when
        /// the publisher negotiated none for its payload type}
        static PayloadType of(Optional<Codec> received) {
            return received.<PayloadType>map(Received::new).orElse(UNNEGOTIATED);
        }

        /// A payload type already in the sender's numbering; a sender that did not negotiate it drops the packet.
        record SenderNumbering() implements PayloadType {
        }

        /// A payload type of the publisher, negotiated for `codec`, which the sender maps to its own type for the
        /// same codec.
        ///
        /// @param codec the publisher's codec
        record Received(Codec codec) implements PayloadType {
            public Received {
                Objects.requireNonNull(codec);
            }
        }

        /// A payload type of the publisher that it did not negotiate.
        record Unnegotiated() implements PayloadType {
        }
    }

    /// Sends a frame on the encoding named `rid`, or on the first encoding when `rid` is empty; never throws for a
    /// network failure, which the sender counts.
    ///
    /// @return whether the frame was taken: `false` when the sender is not negotiated, not sending, has no such
    ///         layer, the layer is inactive or the frame is of another codec than the layer sends
    boolean accept(EncodedFrame frame, Optional<String> rid);

    /// {@return the RTP stream id of the encoding a frame written for `rid` goes to (`""` without simulcast), the
    /// key under which the sink reports that encoding to its track}
    default String encodingOf(Optional<String> rid) {
        return rid.orElse("");
    }

    /// Sends a frame the sender took while its track had the generation `generation`, as for
    /// [#accept(EncodedFrame, Optional)]; a frame an encoded transform hands back after the track was replaced keeps
    /// the generation of the track that wrote it, so it is timed on that track's timeline and not on the new one's.
    ///
    /// @return whether the frame was taken, as for [#accept(EncodedFrame, Optional)]
    default boolean accept(EncodedFrame frame, Optional<String> rid, long generation) {
        return accept(frame, rid);
    }

    /// Sends a forwarded packet; never throws for a network failure.
    ///
    /// @return whether the packet was taken, as for [#accept(EncodedFrame, Optional)]
    boolean forward(Forwarded packet);

    /// Leaves out a packet the sink would otherwise forward, closing its sequence number (and its VP8 picture id) in
    /// the stream it would have gone out on.
    ///
    /// @return whether the number was closed
    default boolean drop(Forwarded packet) {
        return false;
    }

    /// Leaves out a packet of a disabled track, closing its number as [#drop(Forwarded)] does, and holds the source
    /// back until a switch point once the track is enabled again: the subscriber never got the pictures the next
    /// packets reference.
    default void pause(Forwarded packet) {
        drop(packet);
    }

    /// {@return whether the sink currently sends what it is given}
    boolean isSending();

    /// {@return the RTP clock rate of the codec the sink sends written frames with, or an empty optional before a
    /// codec is negotiated}
    default OptionalInt clockRate() {
        return OptionalInt.empty();
    }

    /// Notes that the track writing into the sink ended, so the sink is given nothing more.
    default void trackEnded() {
    }

    /// Notes that the track writing into the sink was enabled or disabled, so it starts or stops sending.
    default void trackEnabledChanged() {
    }
}
