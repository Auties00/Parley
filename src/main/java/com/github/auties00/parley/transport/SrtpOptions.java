package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.srtp.SrtpPolicy;

import java.util.Objects;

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
/// @param maxReceivedPacketLength the longest received RTP or RTCP packet, protected, that is unprotected, from
///                         [#MIN_RECEIVED_PACKET_LENGTH] to [#MAX_RECEIVED_PACKET_LENGTH] bytes: a longer one is dropped
///                         before it is unprotected and counted as malformed. No sender puts media larger than a path's
///                         MTU in one datagram, while the ICE and TURN framing deliver up to 65535 bytes and the jitter
///                         buffers above keep a copy of every packet they hold, so the bound caps what one forged or
///                         oversized datagram costs; a carrier whose messages are larger than a datagram, such as a
///                         data channel, raises it
/// @param classifier       how a received datagram is told apart by its first byte: one of class
///                         [PacketClassifier#RTP_RTCP] is unprotected as SRTP or SRTCP, and any other goes to the
///                         transport's [other receiver][SrtpTransport#setOtherReceiver(PacketReceiver)], or is dropped
///                         and counted as malformed while none is set; [PacketClassifier#RFC7983] by default, whose
///                         class covers the first bytes of RTP version 2
/// @spec https://www.rfc-editor.org/rfc/rfc9335.html RFC 9335: Completely Encrypting RTP Header Extensions and Contributing Sources
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
public record SrtpOptions(boolean cryptex, boolean replayProtection, int replayWindow, int maxReceivedPacketLength,
                          PacketClassifier classifier) {
    /// The smallest replay window, the one RFC 3711 section 3.3.2 requires at least.
    public static final int MIN_REPLAY_WINDOW = SrtpPolicy.MIN_REPLAY_WINDOW_SIZE;

    /// The largest replay window, half the sequence-number space.
    public static final int MAX_REPLAY_WINDOW = SrtpPolicy.MAX_REPLAY_WINDOW_SIZE;

    /// The default replay window: as far back as a sender of this library resends a packet under its original
    /// index, several round trips of video at a few megabits per second.
    public static final int DEFAULT_REPLAY_WINDOW = SrtpSendIndexGuard.WINDOW;

    /// The default longest received packet, 2048 bytes, libwebrtc's `kMaxRtpPacketLen`, past every path MTU media
    /// is sent over.
    public static final int DEFAULT_MAX_RECEIVED_PACKET_LENGTH = 2048;

    /// The smallest bound on received packets: the RTP fixed header.
    public static final int MIN_RECEIVED_PACKET_LENGTH = 12;

    /// The largest bound on received packets, the longest datagram the ICE and TURN framing deliver.
    public static final int MAX_RECEIVED_PACKET_LENGTH = 65535;

    /// The defaults: no cryptex, replay protection on over a window of [#DEFAULT_REPLAY_WINDOW] packets, received
    /// packets of up to [#DEFAULT_MAX_RECEIVED_PACKET_LENGTH] bytes, and the RFC 7983 classifier.
    public static final SrtpOptions DEFAULT = new SrtpOptions(false, true, DEFAULT_REPLAY_WINDOW,
            DEFAULT_MAX_RECEIVED_PACKET_LENGTH, PacketClassifier.RFC7983);

    /// Checks the replay window and the bound on received packets.
    ///
    /// @throws IllegalArgumentException if `replayWindow` is outside [#MIN_REPLAY_WINDOW] to [#MAX_REPLAY_WINDOW], or
    ///                                  `maxReceivedPacketLength` outside [#MIN_RECEIVED_PACKET_LENGTH] to
    ///                                  [#MAX_RECEIVED_PACKET_LENGTH]
    public SrtpOptions {
        Objects.requireNonNull(classifier, "classifier cannot be null");
        if (replayWindow < MIN_REPLAY_WINDOW || replayWindow > MAX_REPLAY_WINDOW) {
            throw new IllegalArgumentException("replayWindow must be between " + MIN_REPLAY_WINDOW + " and "
                    + MAX_REPLAY_WINDOW + ": " + replayWindow);
        }
        if (maxReceivedPacketLength < MIN_RECEIVED_PACKET_LENGTH
                || maxReceivedPacketLength > MAX_RECEIVED_PACKET_LENGTH) {
            throw new IllegalArgumentException("maxReceivedPacketLength must be between " + MIN_RECEIVED_PACKET_LENGTH
                    + " and " + MAX_RECEIVED_PACKET_LENGTH + ": " + maxReceivedPacketLength);
        }
    }

    /// {@return a copy with cryptex on or off}
    ///
    /// @param cryptex whether to encrypt header extensions and CSRCs
    public SrtpOptions withCryptex(boolean cryptex) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier);
    }

    /// {@return a copy with replay protection on or off}
    ///
    /// @param replayProtection whether to reject replayed packets
    public SrtpOptions withReplayProtection(boolean replayProtection) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier);
    }

    /// {@return a copy whose RTP replay window tracks `replayWindow` packets}
    ///
    /// @param replayWindow the packets, from [#MIN_REPLAY_WINDOW] to [#MAX_REPLAY_WINDOW]
    /// @throws IllegalArgumentException if `replayWindow` is out of range
    public SrtpOptions withReplayWindow(int replayWindow) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier);
    }

    /// {@return a copy that unprotects received packets of up to `maxReceivedPacketLength` bytes}
    ///
    /// @param maxReceivedPacketLength the bytes, from [#MIN_RECEIVED_PACKET_LENGTH] to [#MAX_RECEIVED_PACKET_LENGTH]
    /// @throws IllegalArgumentException if `maxReceivedPacketLength` is out of range
    public SrtpOptions withMaxReceivedPacketLength(int maxReceivedPacketLength) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier);
    }

    /// {@return a copy that tells received datagrams apart with `classifier`}
    ///
    /// @param classifier the classifier; only datagrams of class [PacketClassifier#RTP_RTCP] are unprotected
    /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
    public SrtpOptions withClassifier(PacketClassifier classifier) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier);
    }
}
