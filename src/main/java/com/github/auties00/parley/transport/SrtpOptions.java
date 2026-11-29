package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpPolicy;

/// The SRTP settings of an [SrtpTransport] beyond its keys.
///
/// @param cryptex          whether the RTP header extensions and CSRC lists of sent packets are encrypted, as
///                         negotiated with `a=cryptex`; only the AES counter-mode and GCM suites support it, and under
///                         them received cryptex packets are unprotected whatever this option
/// @param replayProtection whether received packets are checked against the replay window of their SSRC; turning it
///                         off is only for test tools and recorders that must see retransmitted duplicates
/// @param replayWindow     the received RTP packets, the newest included, the replay window of each SSRC tracks, from
///                         [#MIN_REPLAY_WINDOW] to [#MAX_REPLAY_WINDOW]: a packet that many or more sequence numbers
///                         behind the newest one is dropped as a replay. A NACK answered without RTX resends a packet
///                         under its original sequence number about one round trip after the loss, so the window must
///                         cover the packets sent in that time; SRTCP keeps a window of [#MIN_REPLAY_WINDOW] packets
/// @spec https://www.rfc-editor.org/rfc/rfc9335.html RFC 9335: Completely Encrypting RTP Header Extensions and Contributing Sources
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
public record SrtpOptions(boolean cryptex, boolean replayProtection, int replayWindow) {
    /// The smallest replay window, the one RFC 3711 section 3.3.2 requires at least.
    public static final int MIN_REPLAY_WINDOW = SrtpPolicy.MIN_REPLAY_WINDOW_SIZE;

    /// The largest replay window, half the sequence-number space.
    public static final int MAX_REPLAY_WINDOW = SrtpPolicy.MAX_REPLAY_WINDOW_SIZE;

    /// The default replay window: as far back as a sender of this library resends a packet under its original
    /// index, several round trips of video at a few megabits per second.
    public static final int DEFAULT_REPLAY_WINDOW = SrtpSendIndexGuard.WINDOW;

    /// The defaults: no cryptex, replay protection on over a window of [#DEFAULT_REPLAY_WINDOW] packets.
    public static final SrtpOptions DEFAULT = new SrtpOptions(false, true, DEFAULT_REPLAY_WINDOW);

    /// Checks the replay window.
    ///
    /// @throws IllegalArgumentException if `replayWindow` is outside [#MIN_REPLAY_WINDOW] to [#MAX_REPLAY_WINDOW]
    public SrtpOptions {
        if (replayWindow < MIN_REPLAY_WINDOW || replayWindow > MAX_REPLAY_WINDOW) {
            throw new IllegalArgumentException("replayWindow must be between " + MIN_REPLAY_WINDOW + " and "
                    + MAX_REPLAY_WINDOW + ": " + replayWindow);
        }
    }

    /// {@return a copy with cryptex on or off}
    ///
    /// @param cryptex whether to encrypt header extensions and CSRCs
    public SrtpOptions withCryptex(boolean cryptex) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow);
    }

    /// {@return a copy with replay protection on or off}
    ///
    /// @param replayProtection whether to reject replayed packets
    public SrtpOptions withReplayProtection(boolean replayProtection) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow);
    }

    /// {@return a copy whose RTP replay window tracks `replayWindow` packets}
    ///
    /// @param replayWindow the packets, from [#MIN_REPLAY_WINDOW] to [#MAX_REPLAY_WINDOW]
    /// @throws IllegalArgumentException if `replayWindow` is out of range
    public SrtpOptions withReplayWindow(int replayWindow) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow);
    }
}
