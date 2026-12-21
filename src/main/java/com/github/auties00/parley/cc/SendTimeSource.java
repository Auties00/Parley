package com.github.auties00.parley.cc;

import java.util.Map;
import java.util.Objects;

/// Where a receive-side estimator such as [RembGenerator] reads the departure time of each packet it compares with
/// the packet's arrival.
///
/// - [#absSendTime()]: the `abs-send-time` header extension, the sender's clock at the moment the packet left, which
///   the sender's whole session shares. Senders that negotiate it for REMB write it on every packet.
/// - [#rtpTimestamp(Map)]: the RTP timestamp, the media clock of the packet's source, for peers that send no
///   `abs-send-time`. It is the capture time rather than the send time, and each source has its own clock and random
///   offset, so the estimator follows each SSRC apart and takes the most severe of their states; the packets of one
///   frame share a timestamp and form one group, so frame pacing and encoder jitter show as delay variation. It is
///   the classic single-stream receive-side estimate, coarser than `abs-send-time` but available from any sender.
/// - A [CustomSendTimeSource]: a header extension of the application's own choosing, such as a wider send time, a
///   capture time, or a timestamp a deployment's senders write with a
///   [com.github.auties00.parley.rtp.session.SendTimeStamper].
///
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/abs-send-time/README.md Absolute Send Time
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1 RFC 3550 section 5.1: RTP Fixed Header Fields
public sealed interface SendTimeSource permits SendTimeSource.AbsSendTime, SendTimeSource.RtpTimestamp,
        CustomSendTimeSource {
    /// {@return the source that reads the 24-bit `abs-send-time` extension, seconds in 6.18 fixed point}
    static SendTimeSource absSendTime() {
        return AbsSendTime.INSTANCE;
    }

    /// {@return the source that reads the RTP timestamp of the packets of the payload types `clockRates` names, each
    /// on its media clock}
    ///
    /// A session reports every packet it receives, of every stream, to its arrival observer. The estimator reads the
    /// delay of the packets of the payload types named here only: those of other payload types (audio on another
    /// clock, a retransmission or FEC stream, which carries the timestamps of the media it repairs) still count
    /// toward the incoming rate and the SSRCs a report lists, but would read as a delay trend.
    ///
    /// @param clockRates the media clock rate, in hertz, of each payload type whose timestamps the estimator reads;
    ///                   not empty
    /// @throws IllegalArgumentException if `clockRates` is empty, names a payload type outside `0..127`, or a clock
    ///                                  rate that is not positive
    static SendTimeSource rtpTimestamp(Map<Integer, Integer> clockRates) {
        return new RtpTimestamp(clockRates);
    }

    /// {@return the source that reads the RTP timestamp of the packets of one payload type, on a media clock of
    /// `clockRate` ticks per second}
    ///
    /// It is [#rtpTimestamp(Map)] with a single payload type: the packets of any other payload type count toward
    /// the incoming rate only.
    ///
    /// @param payloadType the payload type, `0..127`
    /// @param clockRate   the media clock rate, in hertz, positive (`90000` for video)
    /// @throws IllegalArgumentException if `payloadType` is outside `0..127` or `clockRate` is not positive
    static SendTimeSource rtpTimestamp(int payloadType, int clockRate) {
        return new RtpTimestamp(Map.of(payloadType, clockRate));
    }

    /// The `abs-send-time` source; [#absSendTime()] returns its only instance.
    record AbsSendTime() implements SendTimeSource {
        /// The instance [#absSendTime()] returns.
        private static final AbsSendTime INSTANCE = new AbsSendTime();
    }

    /// The RTP timestamp source.
    ///
    /// @param clockRates the media clock rate, in hertz, of each payload type whose timestamps the estimator reads,
    ///                   an unmodifiable map
    record RtpTimestamp(Map<Integer, Integer> clockRates) implements SendTimeSource {
        /// Validates the payload types and clock rates, and copies the map.
        ///
        /// @throws IllegalArgumentException if `clockRates` is empty, names a payload type outside `0..127`, or a
        ///                                  clock rate that is not positive
        public RtpTimestamp {
            clockRates = Map.copyOf(Objects.requireNonNull(clockRates, "clockRates"));
            if (clockRates.isEmpty()) {
                throw new IllegalArgumentException("clockRates must name a payload type");
            }
            clockRates.forEach((payloadType, clockRate) -> {
                if (payloadType < 0 || payloadType > 127) {
                    throw new IllegalArgumentException("payload type must be in 0..127: " + payloadType);
                }
                if (clockRate <= 0) {
                    throw new IllegalArgumentException("clockRate must be positive: " + clockRate);
                }
            });
        }
    }
}
