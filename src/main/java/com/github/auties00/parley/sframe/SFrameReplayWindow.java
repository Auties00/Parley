package com.github.auties00.parley.sframe;

import java.util.Arrays;

/// The anti-replay window of one decryption key, the counter-based mitigation of RFC 3711 section 3.3.2 that RFC 9605
/// section 9.3 suggests, over the SFrame counter.
///
/// The window remembers the highest counter accepted and which of the `size` counters below it were accepted. A
/// counter above the highest is new; one within the window is new unless its bit is set; one older than the window
/// is refused, since the window no longer knows whether it was seen. The bits are a ring indexed by the counter
/// modulo the size, so advancing clears only the bits of the counters skipped. Counters are unsigned. Not thread-safe:
/// the context uses it under its key's lock.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-9.3 RFC 9605 section 9.3: Anti-Replay
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.2 RFC 3711 section 3.3.2: Replay Protection
final class SFrameReplayWindow {
    /// The bits, `size / 64` words; bit `counter % size` is set when that counter was accepted.
    private final long[] bits;

    /// The number of counters remembered below the highest, a power of two of at least 64.
    private final int size;

    /// The highest counter accepted, unsigned; meaningful once [#started].
    private long highest;

    /// Whether a counter was accepted yet.
    private boolean started;

    /// Creates an empty window of `size` counters.
    ///
    /// @param size a power of two of at least 64
    SFrameReplayWindow(int size) {
        this.size = size;
        this.bits = new long[size >>> 6];
    }

    /// {@return whether `counter` would be accepted: newer than the highest, or within the window and not seen}
    boolean isFresh(long counter) {
        if (!started || Long.compareUnsigned(counter, highest) > 0) {
            return true;
        }
        var age = highest - counter;
        if (Long.compareUnsigned(age, size) >= 0) {
            return false;
        }
        var slot = (int) (counter & (size - 1));
        return (bits[slot >>> 6] & 1L << slot) == 0;
    }

    /// Records `counter` as accepted, after it authenticated; it must be [#isFresh(long)].
    void accept(long counter) {
        if (!started) {
            started = true;
            highest = counter;
        } else if (Long.compareUnsigned(counter, highest) > 0) {
            var advance = counter - highest;
            if (Long.compareUnsigned(advance, size) >= 0) {
                Arrays.fill(bits, 0L);
            } else {
                for (var skipped = highest + 1; skipped != counter; skipped++) {
                    var slot = (int) (skipped & (size - 1));
                    bits[slot >>> 6] &= ~(1L << slot);
                }
            }
            highest = counter;
        }
        var slot = (int) (counter & (size - 1));
        bits[slot >>> 6] |= 1L << slot;
    }
}
