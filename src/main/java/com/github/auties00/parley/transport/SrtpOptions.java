package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.srtp.SrtpIndexListener;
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
/// @param indexListener    told the index of every packet the transport protects and of every received packet that
///                         authenticates, with primitive arguments, on the thread that transformed it and before the
///                         packet is sent or delivered: the 48-bit extended index (rollover counter and sequence
///                         number) of RTP and the 31-bit SRTCP index of RTCP, for an application that carries the
///                         rollover counter in its signaling (RFC 4771), reports the highest index of each stream, or
///                         hands a stream to another transport. It runs on the packet path, so it is quick, never
///                         blocks and allocates nothing; a received packet the transport drops after it authenticated,
///                         as the guard of [SrtpKeying.Symmetric] or an SDES lifetime drops one, is reported too, since
///                         its index moved the stream's rollover counter and replay window. An exception it throws
///                         is logged and changes nothing: the packet is still sent or delivered, and its index stays
///                         spent. [#NO_INDEX_LISTENER] by default, which costs nothing
/// @param packetHook       the hook on the datagrams sent and received, for data carried after the authentication tag;
///                         [SrtpPacketHook#NONE] by default
/// @spec https://www.rfc-editor.org/rfc/rfc9335.html RFC 9335: Completely Encrypting RTP Header Extensions and Contributing Sources
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc4771.html RFC 4771: Integrity Transform Carrying Roll-Over Counter for the Secure Real-time Transport Protocol (SRTP)
public record SrtpOptions(boolean cryptex, boolean replayProtection, int replayWindow, int maxReceivedPacketLength,
                          PacketClassifier classifier, SrtpIndexListener indexListener, SrtpPacketHook packetHook) {
    /// The index listener that is told nothing; a transport given it sets no listener on its contexts, so it costs
    /// nothing per packet.
    public static final SrtpIndexListener NO_INDEX_LISTENER = new SrtpIndexListener() {
        @Override
        public String toString() {
            return "SrtpOptions.NO_INDEX_LISTENER";
        }
    };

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
    /// packets of up to [#DEFAULT_MAX_RECEIVED_PACKET_LENGTH] bytes, the RFC 7983 classifier, no index listener and
    /// no packet hook.
    public static final SrtpOptions DEFAULT = new SrtpOptions(false, true, DEFAULT_REPLAY_WINDOW,
            DEFAULT_MAX_RECEIVED_PACKET_LENGTH, PacketClassifier.RFC7983, NO_INDEX_LISTENER, SrtpPacketHook.NONE);

    /// Checks the replay window, the bound on received packets and the hook's tailroom.
    ///
    /// @throws IllegalArgumentException if `replayWindow` is outside [#MIN_REPLAY_WINDOW] to [#MAX_REPLAY_WINDOW],
    ///                                  `maxReceivedPacketLength` outside [#MIN_RECEIVED_PACKET_LENGTH] to
    ///                                  [#MAX_RECEIVED_PACKET_LENGTH], or the hook's
    ///                                  [extra tailroom][SrtpPacketHook#extraTailroom()] outside `0` to
    ///                                  [SrtpPacketHook#MAX_EXTRA_TAILROOM]
    public SrtpOptions {
        Objects.requireNonNull(classifier, "classifier cannot be null");
        Objects.requireNonNull(indexListener, "indexListener cannot be null");
        Objects.requireNonNull(packetHook, "packetHook cannot be null");
        var tailroom = packetHook.extraTailroom();
        if (tailroom < 0 || tailroom > SrtpPacketHook.MAX_EXTRA_TAILROOM) {
            throw new IllegalArgumentException("the packet hook's extra tailroom must be between 0 and "
                    + SrtpPacketHook.MAX_EXTRA_TAILROOM + ": " + tailroom);
        }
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
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier,
                indexListener, packetHook);
    }

    /// {@return a copy with replay protection on or off}
    ///
    /// @param replayProtection whether to reject replayed packets
    public SrtpOptions withReplayProtection(boolean replayProtection) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier,
                indexListener, packetHook);
    }

    /// {@return a copy whose RTP replay window tracks `replayWindow` packets}
    ///
    /// @param replayWindow the packets, from [#MIN_REPLAY_WINDOW] to [#MAX_REPLAY_WINDOW]
    /// @throws IllegalArgumentException if `replayWindow` is out of range
    public SrtpOptions withReplayWindow(int replayWindow) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier,
                indexListener, packetHook);
    }

    /// {@return a copy that unprotects received packets of up to `maxReceivedPacketLength` bytes}
    ///
    /// @param maxReceivedPacketLength the bytes, from [#MIN_RECEIVED_PACKET_LENGTH] to [#MAX_RECEIVED_PACKET_LENGTH]
    /// @throws IllegalArgumentException if `maxReceivedPacketLength` is out of range
    public SrtpOptions withMaxReceivedPacketLength(int maxReceivedPacketLength) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier,
                indexListener, packetHook);
    }

    /// {@return a copy that tells received datagrams apart with `classifier`}
    ///
    /// @param classifier the classifier; only datagrams of class [PacketClassifier#RTP_RTCP] are unprotected
    /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
    public SrtpOptions withClassifier(PacketClassifier classifier) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier,
                indexListener, packetHook);
    }

    /// {@return a copy that tells `indexListener` the index of every packet protected and authenticated}
    ///
    /// @param indexListener the listener, or [#NO_INDEX_LISTENER] for none
    /// @spec https://www.rfc-editor.org/rfc/rfc4771.html RFC 4771: Integrity Transform Carrying Roll-Over Counter for the Secure Real-time Transport Protocol (SRTP)
    public SrtpOptions withIndexListener(SrtpIndexListener indexListener) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier,
                indexListener, packetHook);
    }

    /// {@return a copy whose transports run `packetHook` on every datagram they send and receive}
    ///
    /// @param packetHook the hook, or [SrtpPacketHook#NONE] for none
    /// @throws IllegalArgumentException if the hook's extra tailroom is outside `0` to
    ///                                  [SrtpPacketHook#MAX_EXTRA_TAILROOM]
    public SrtpOptions withPacketHook(SrtpPacketHook packetHook) {
        return new SrtpOptions(cryptex, replayProtection, replayWindow, maxReceivedPacketLength, classifier,
                indexListener, packetHook);
    }
}
