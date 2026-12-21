package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;

import java.util.Objects;

/// The parameters of a raw send stream ([RtpRawStream]): RTP packets of any payload type on one SSRC, every one
/// with the same RTP timestamp, for data that has no media clock, such as application metadata or control messages
/// an application carries in RTP so they share the media's transport, keys and congestion control.
///
/// A raw stream has no clock: its timestamp is the caller's and never advances, it sends no sender report, so a
/// receiver never maps its timestamp to wall-clock time and never synchronizes it with audio or video, and it is not
/// an encoding, so no bitrate is allocated to it and no probe or padding is sent on it. Its packets still take their
/// sequence numbers, the transport-wide sequence number and send time the session stamps, and the session's SSRC
/// collision handling and BYE.
///
/// @param ssrc       the SSRC, an unsigned 32-bit value, the caller's
/// @param timestamp  the RTP timestamp of every packet, an unsigned 32-bit value; `0` by default
/// @param extensions the header extensions of the packets; a constant extension in it is written on every packet
/// @param priority   the scheduling priority of the packets; [OutgoingPacketScheduler.Priority#AUDIO] by default,
///                   which a pacer sends without pacing
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1 RFC 3550 section 5.1: RTP Fixed Header Fields
public record RawStreamConfig(long ssrc, long timestamp, HeaderExtensionMap extensions,
                              OutgoingPacketScheduler.Priority priority) {
    /// Validates the fields.
    ///
    /// @throws IllegalArgumentException if `ssrc` or `timestamp` is out of range, or the MID extension is negotiated,
    ///                                  which a raw stream has no value for
    public RawStreamConfig {
        SessionChecks.ssrc(ssrc, "ssrc");
        if (timestamp < 0 || timestamp > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("timestamp must be an unsigned 32-bit value: " + timestamp);
        }
        Objects.requireNonNull(extensions, "extensions cannot be null");
        Objects.requireNonNull(priority, "priority cannot be null");
        if (extensions.contains(HeaderExtensionUris.MID)) {
            throw new IllegalArgumentException("a raw stream cannot negotiate the MID extension");
        }
    }

    /// {@return a builder for a raw stream on `ssrc`, with the timestamp `0`, no header extension and audio priority}
    ///
    /// @param ssrc the SSRC
    public static Builder builder(long ssrc) {
        return new Builder(ssrc);
    }

    /// {@return the configuration of the send stream that carries the raw stream: no m-section, no feedback, no
    /// repair}
    ///
    /// Its payload type and clock rate are placeholders the stream never uses: a raw stream sends only through
    /// `RtpSendStream.sendRaw`, which takes the payload type of each packet and moves no clock.
    SendStreamConfig sendConfig() {
        return SendStreamConfig.bySsrc(ssrc, 0, 1).extensions(extensions).build();
    }

    /// Builds a [RawStreamConfig] field by field.
    public static final class Builder {
        private final long ssrc;
        private long timestamp;
        private HeaderExtensionMap extensions = HeaderExtensionMap.empty();
        private OutgoingPacketScheduler.Priority priority = OutgoingPacketScheduler.Priority.AUDIO;

        private Builder(long ssrc) {
            this.ssrc = ssrc;
        }

        /// Sets the RTP timestamp of every packet.
        ///
        /// @param timestamp the timestamp, an unsigned 32-bit value
        /// @return this builder
        public Builder timestamp(long timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /// Sets the header extensions of the packets.
        ///
        /// @param extensions the extension ids, framing and constant extension
        /// @return this builder
        public Builder extensions(HeaderExtensionMap extensions) {
            this.extensions = Objects.requireNonNull(extensions, "extensions cannot be null");
            return this;
        }

        /// Sets the scheduling priority of the packets.
        ///
        /// @param priority the priority
        /// @return this builder
        public Builder priority(OutgoingPacketScheduler.Priority priority) {
            this.priority = Objects.requireNonNull(priority, "priority cannot be null");
            return this;
        }

        /// {@return the configuration}
        ///
        /// @throws IllegalArgumentException if a field is out of range, as [RawStreamConfig] checks
        public RawStreamConfig build() {
            return new RawStreamConfig(ssrc, timestamp, extensions, priority);
        }
    }
}
