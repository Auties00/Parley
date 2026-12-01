package com.github.auties00.parley.peer;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// What the application's encoder or decoder reports about one frame, so the statistics can carry the members only
/// the codec knows: the W3C `framesDecoded`, `keyFramesDecoded`, `totalDecodeTime` and `qpSum` of an inbound stream
/// ([RemoteTrack#reportDecoded(CodecReport)]), and the `totalEncodeTime`, `qpSum` and `totalEncodedBytesTarget` of an
/// outbound one ([LocalTrack#reportEncoded(CodecReport)]).
///
/// Parley does not encode or decode; without reports those members are absent from the statistics.
///
/// {@snippet lang = java :
/// var started = System.nanoTime();
/// var picture = decoder.decode(frame);
/// track.reportDecoded(CodecReport.of(frame.keyFrame(), Duration.ofNanos(System.nanoTime() - started))
///         .withQp(picture.quantizer()));
/// }
///
/// @param rid       the RTP stream id of the simulcast layer the frame was encoded for, or an empty optional for the
///                  only or first layer; decode reports ignore it
/// @param keyFrame  whether the frame was a key frame
/// @param duration  the time the codec spent on the frame
/// @param qp        the frame's quantization parameter as the codec defines it, or an empty optional when the codec
///                  has none or did not expose it
/// @param encodedBytesTarget the size in bytes the encoder was asked to produce for the frame, or an empty optional
///                  when it had no target or the report is a decode report
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
public record CodecReport(Optional<String> rid, boolean keyFrame, Duration duration, OptionalInt qp,
                          OptionalLong encodedBytesTarget) {
    /// Creates a report.
    ///
    /// @param rid                the layer, or an empty optional
    /// @param keyFrame           whether the frame was a key frame
    /// @param duration           the codec time, not negative
    /// @param qp                 the quantization parameter, not negative, or an empty optional
    /// @param encodedBytesTarget the target frame size in bytes, not negative, or an empty optional
    /// @throws IllegalArgumentException if `duration`, `qp` or `encodedBytesTarget` is negative
    public CodecReport {
        Objects.requireNonNull(rid, "rid cannot be null");
        Objects.requireNonNull(duration, "duration cannot be null");
        Objects.requireNonNull(qp, "qp cannot be null");
        Objects.requireNonNull(encodedBytesTarget, "encodedBytesTarget cannot be null");
        if (duration.isNegative()) {
            throw new IllegalArgumentException("duration cannot be negative: " + duration);
        }
        if (qp.isPresent() && qp.getAsInt() < 0) {
            throw new IllegalArgumentException("qp cannot be negative: " + qp.getAsInt());
        }
        if (encodedBytesTarget.isPresent() && encodedBytesTarget.getAsLong() < 0) {
            throw new IllegalArgumentException("encodedBytesTarget cannot be negative: "
                    + encodedBytesTarget.getAsLong());
        }
    }

    /// {@return a report of a frame of the only or first layer, without a quantization parameter}
    ///
    /// @param keyFrame whether the frame was a key frame
    /// @param duration the time the codec spent on it
    /// @throws IllegalArgumentException if `duration` is negative
    public static CodecReport of(boolean keyFrame, Duration duration) {
        return new CodecReport(Optional.empty(), keyFrame, duration, OptionalInt.empty(), OptionalLong.empty());
    }

    /// {@return a copy for the simulcast layer named `newRid`}
    ///
    /// @param newRid the RTP stream id
    public CodecReport withRid(String newRid) {
        return new CodecReport(Optional.of(Objects.requireNonNull(newRid, "newRid cannot be null")), keyFrame,
                duration, qp, encodedBytesTarget);
    }

    /// {@return a copy with a quantization parameter}
    ///
    /// @param newQp the quantization parameter, not negative
    /// @throws IllegalArgumentException if `newQp` is negative
    public CodecReport withQp(int newQp) {
        return new CodecReport(rid, keyFrame, duration, OptionalInt.of(newQp), encodedBytesTarget);
    }

    /// {@return a copy with the size the encoder was asked to produce for the frame}
    ///
    /// @param bytes the target size in bytes, not negative
    /// @throws IllegalArgumentException if `bytes` is negative
    public CodecReport withEncodedBytesTarget(long bytes) {
        return new CodecReport(rid, keyFrame, duration, qp, OptionalLong.of(bytes));
    }
}
