package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;

import java.util.Optional;

/// A local track the application writes encoded frames into, which every sender it is attached to packetizes: an
/// [audio][LocalAudioTrack] or a [video][LocalVideoTrack] track.
///
/// A [forwarded track][LocalForwardedTrack] is not one: it carries RTP packets whose sequence numbers and timestamps
/// its senders rewrite, and frames packetized into the same RTP stream would collide with them.
///
/// @spec https://www.w3.org/TR/mediacapture-streams/ Media Capture and Streams
public abstract sealed class LocalEncodedTrack extends LocalTrack permits LocalAudioTrack, LocalVideoTrack {
    /// Creates a track.
    LocalEncodedTrack(String id, MediaKind kind) {
        super(id, kind);
    }

    /// Writes one encoded frame to every sender the track is attached to.
    ///
    /// A frame no sender takes is dropped and counted in [#framesDropped()]: the track is disabled, attached to no
    /// sender, or its senders are not negotiated yet or do not send. On a simulcast sender the frame goes to the
    /// first encoding; [LocalVideoTrack#write(EncodedFrame, String)] targets a layer.
    ///
    /// A sender packetizes the frame as the codec of its [encoding][LocalTrackEvent.EncodingChanged#codec()], so
    /// it does not take a frame of another codec: one that [names][EncodedFrame#codec()] a codec of another media
    /// type or clock rate, or names none and carries the metadata of another codec's payload format (a
    /// [com.github.auties00.parley.media.Vp8FrameMetadata] on a layer that sends H.264). Naming the codec keeps the
    /// frames an encoder writes after a codec change, before it follows the event, off the wire; a frame with
    /// audio or generic metadata that names no codec is sent as whatever codec the layer sends. When the first frame
    /// a layer sends with a new codec is not a key frame, the track raises [LocalTrackEvent.KeyFrameRequested].
    ///
    /// An audio frame is never split across packets, so one larger than
    /// [the largest audio payload][com.github.auties00.parley.payload.PacketizerConfig#AUDIO_PAYLOAD_SIZE] is
    /// refused; that size holds every single-frame Opus packet, while a packet of several frames fits only up to the
    /// bitrate the payload size states. A frame a sender's payload format cannot carry for another reason is not
    /// taken by that sender, and counted as dropped when no other sender takes it.
    ///
    /// @param frame the frame, whose RTP timestamp is in the clock rate of the negotiated codec
    /// @throws IllegalArgumentException if the frame's kind differs from the track's, or it is an audio frame larger
    ///                                  than the largest audio payload
    /// @throws IllegalStateException    if the track has ended
    public void write(EncodedFrame frame) {
        writeFrame(frame, Optional.empty());
    }
}
