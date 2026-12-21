package com.github.auties00.parley.payload;

/// The RTP clock and channel count an Opus stream is sent with.
///
/// RFC 7587 fixes both: the RTP clock of Opus runs at 48 kHz whatever the audio bandwidth, and every `a=rtpmap`
/// states two channels, mono and stereo streams alike; [#RFC_7587] is that profile, and the one every peer that
/// follows the RFC (every browser) uses. Some stacks run Opus on another clock instead, typically the rate they
/// decode at (8 or 16 kHz), with the channel count of the stream: a legacy SIP gateway, an embedded endpoint, a media
/// server with its own signaling, or a replay of a stream recorded from one. Any other profile is an interoperability
/// mode for such a peer, outside RFC 7587: an [OpusFormat] with it reads the packets' table-of-contents durations,
/// which Opus counts in 48 kHz samples, scaled to the profile's clock, so its timestamp steps, playout timing and
/// sender reports run at that clock. Only an application that knows its peer runs such a clock chooses it, through
/// [OpusFormat#of(com.github.auties00.parley.media.Codec, OpusRtpProfile)] or a [PayloadFormatRegistry]:
/// [PayloadFormat#of(com.github.auties00.parley.media.Codec)] accepts only Opus at 48 kHz with two channels.
///
/// A duration is scaled exactly when the clock rate is a multiple of 400 Hz, the rate at which the shortest Opus
/// frame, 2.5 ms, lasts a whole number of ticks (8 kHz: 20 ticks; 16 kHz: 40 ticks); at any other rate it is
/// rounded to the nearest tick, per packet.
///
/// @param clockRate the RTP clock rate in hertz, positive
/// @param channels  the channel count the codec states, `1..255`
/// @spec https://www.rfc-editor.org/rfc/rfc7587.html RFC 7587: RTP Payload Format for the Opus Speech and Audio Codec
/// @spec https://www.rfc-editor.org/rfc/rfc6716.html RFC 6716: Definition of the Opus Audio Codec
public record OpusRtpProfile(int clockRate, int channels) {
    /// The profile of RFC 7587: a 48 kHz RTP clock and two channels.
    public static final OpusRtpProfile RFC_7587 = new OpusRtpProfile(OpusRtpProfile.OPUS_RATE, 2);

    /// The rate Opus counts its frame durations at, in hertz.
    static final int OPUS_RATE = 48000;

    /// Creates a profile.
    ///
    /// @param clockRate the RTP clock rate
    /// @param channels  the channel count
    /// @throws IllegalArgumentException if `clockRate` is not positive or `channels` is outside `1..255`
    public OpusRtpProfile {
        if (clockRate <= 0) {
            throw new IllegalArgumentException("clockRate must be positive: " + clockRate);
        }
        if (channels < 1 || channels > 255) {
            throw new IllegalArgumentException("channels must be 1..255: " + channels);
        }
    }

    /// {@return the profile of a clock rate and a channel count; [#RFC_7587] for 48 kHz and two channels}
    ///
    /// @param clockRate the RTP clock rate in hertz
    /// @param channels  the channel count the codec states
    /// @throws IllegalArgumentException if `clockRate` is not positive or `channels` is outside `1..255`
    public static OpusRtpProfile of(int clockRate, int channels) {
        return clockRate == OPUS_RATE && channels == 2 ? RFC_7587 : new OpusRtpProfile(clockRate, channels);
    }

    /// {@return whether this is the profile of RFC 7587}
    public boolean isStandard() {
        return clockRate == OPUS_RATE && channels == 2;
    }

    /// {@return a duration counted in 48 kHz Opus samples, in ticks of this profile's clock, rounded to the nearest
    /// tick}
    ///
    /// @param opusSamples the duration in 48 kHz samples, non-negative
    public int ticks(int opusSamples) {
        if (clockRate == OPUS_RATE) {
            return opusSamples;
        }
        return (int) ((opusSamples * (long) clockRate + OPUS_RATE / 2) / OPUS_RATE);
    }
}
