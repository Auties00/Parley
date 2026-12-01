package com.github.auties00.parley.peer;

import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;

/// The sums of the [CodecReport]s of one encoder or decoder, and the name of its implementation.
final class CodecCounters {
    /// A snapshot, with every member absent before the first report.
    ///
    /// @param frames         the frames reported
    /// @param keyFrames      the key frames reported
    /// @param totalTime      the codec time of every frame reported, in seconds
    /// @param qpSum          the sum of the quantization parameters, present once a report carried one
    /// @param implementation the implementation name the application set
    /// @param encodedBytesTarget the sum of the encoder targets, present once a report carried one
    record Snapshot(OptionalLong frames, OptionalLong keyFrames, OptionalDouble totalTime, OptionalLong qpSum,
                    Optional<String> implementation, OptionalLong encodedBytesTarget) {
        /// The snapshot of counters no report reached.
        static final Snapshot NONE = new Snapshot(OptionalLong.empty(), OptionalLong.empty(), OptionalDouble.empty(),
                OptionalLong.empty(), Optional.empty(), OptionalLong.empty());

        /// {@return the sums of this snapshot's reports and `other`'s, with this snapshot's implementation name}
        Snapshot plus(Snapshot other) {
            if (other.frames().isEmpty()) {
                return this;
            }
            if (frames.isEmpty()) {
                return new Snapshot(other.frames(), other.keyFrames(), other.totalTime(), other.qpSum(),
                        implementation, other.encodedBytesTarget());
            }
            return new Snapshot(OptionalLong.of(frames.getAsLong() + other.frames().getAsLong()),
                    OptionalLong.of(keyFrames.getAsLong() + other.keyFrames().getAsLong()),
                    OptionalDouble.of(totalTime.getAsDouble() + other.totalTime().getAsDouble()),
                    sum(qpSum, other.qpSum()), implementation, sum(encodedBytesTarget, other.encodedBytesTarget()));
        }

        /// {@return the sum of two optional counters, saturating instead of overflowing; absent when both are}
        private static OptionalLong sum(OptionalLong first, OptionalLong second) {
            if (first.isEmpty()) {
                return second;
            }
            if (second.isEmpty()) {
                return first;
            }
            var a = first.getAsLong();
            var b = second.getAsLong();
            return OptionalLong.of(b > Long.MAX_VALUE - a ? Long.MAX_VALUE : a + b);
        }
    }

    /// Guards every field.
    private final Object lock = new Object();
    /// The frames reported.
    private long frames;
    /// The key frames reported.
    private long keyFrames;
    /// The codec time, in nanoseconds; saturates instead of overflowing.
    private long totalNanos;
    /// The sum of the quantization parameters.
    private long qpSum;
    /// Whether a report carried a quantization parameter.
    private boolean qp;
    /// The sum of the encoder targets, in bytes; saturates instead of overflowing.
    private long encodedBytesTarget;
    /// Whether a report carried an encoder target.
    private boolean target;
    /// The implementation name, or `null`.
    private String implementation;

    /// Adds a report.
    void add(CodecReport report) {
        synchronized (lock) {
            frames++;
            if (report.keyFrame()) {
                keyFrames++;
            }
            long nanos;
            try {
                nanos = report.duration().toNanos();
            } catch (ArithmeticException exception) {
                nanos = Long.MAX_VALUE;
            }
            totalNanos = nanos > Long.MAX_VALUE - totalNanos ? Long.MAX_VALUE : totalNanos + nanos;
            if (report.qp().isPresent()) {
                qp = true;
                qpSum += report.qp().getAsInt();
            }
            if (report.encodedBytesTarget().isPresent()) {
                target = true;
                var bytes = report.encodedBytesTarget().getAsLong();
                encodedBytesTarget = bytes > Long.MAX_VALUE - encodedBytesTarget ? Long.MAX_VALUE
                        : encodedBytesTarget + bytes;
            }
        }
    }

    /// Sets the implementation name.
    void implementation(String name) {
        synchronized (lock) {
            implementation = name;
        }
    }

    /// {@return the counters now}
    Snapshot snapshot() {
        synchronized (lock) {
            if (frames == 0) {
                return new Snapshot(OptionalLong.empty(), OptionalLong.empty(), OptionalDouble.empty(),
                        OptionalLong.empty(), Optional.ofNullable(implementation), OptionalLong.empty());
            }
            return new Snapshot(OptionalLong.of(frames), OptionalLong.of(keyFrames),
                    OptionalDouble.of(totalNanos / 1e9), qp ? OptionalLong.of(qpSum) : OptionalLong.empty(),
                    Optional.ofNullable(implementation),
                    target ? OptionalLong.of(encodedBytesTarget) : OptionalLong.empty());
        }
    }
}
