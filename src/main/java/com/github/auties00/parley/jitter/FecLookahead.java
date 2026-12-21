package com.github.auties00.parley.jitter;

import java.nio.ByteBuffer;

/// Tells an [AudioPlayoutBuffer] how much earlier audio a frame carries as in-band redundancy, so that a frame that
/// did not arrive can be rebuilt from the frame after it instead of being concealed: the low-bitrate redundancy of an
/// Opus SILK or hybrid frame (LBRR), or the equivalent of another speech codec.
///
/// When a frame is missing and the buffer already holds the frame that follows the gap, the buffer asks the lookahead
/// how much audio before it that frame carries. When that covers the whole gap, the
/// [missing outcome][AudioPlayout.Missing] it hands out names the frame as its
/// [lookahead][AudioPlayout.Missing#lookahead()], and the application decodes the missing audio from it in its
/// decoder's redundancy mode (for Opus, `opus_decode` with `decode_fec` set and the missing duration as the frame
/// size). The buffer still plays that frame normally at its own instant, and counts the missing outcome as
/// concealed, since it cannot know whether the application used the redundancy. Parley never decodes: the lookahead
/// reads only what it needs to tell whether the redundancy is there, such as a flag in the frame's first bytes.
///
/// {@snippet lang = java :
/// // A format whose first byte has its top bit set when the frame carries the previous 20 ms at 16 kHz
/// FecLookahead lookahead = (frame, offset, length) -> length > 0 && (frame.get(offset) & 0x80) != 0 ? 320 : 0;
/// var buffer = AudioPlayoutBuffer.create(format, AudioPlayoutConfig.defaults().withFecLookahead(lookahead));
///
/// switch (buffer.next()) {
///     case AudioPlayout.Missing(var timestamp, var duration, var next) when next.isPresent() ->
///             speaker.play(decoder.decodeRedundancy(next.get().data(), duration));
///     case AudioPlayout.Missing missing -> speaker.play(decoder.conceal(missing.duration()));
///     case AudioPlayout.Frame(var frame, var duration) -> speaker.play(decoder.decode(frame.data()));
///     case AudioPlayout.Silence(var duration) -> speaker.play(comfortNoise(duration));
/// }
/// }
///
/// # Threading
///
/// The buffer calls the lookahead holding its lock, on the thread that pulls outcomes, only for a missing frame whose
/// successor it holds, so it is off the per-packet path. A call must be quick, must not block and must not call back
/// into the buffer. One lookahead may serve several buffers, which call it concurrently, so an implementation keeps no
/// mutable state.
///
/// @implSpec An implementation reads only the bytes `[offset, offset + length)` of the buffer, never changes the
/// buffer, its position or its limit, and keeps no reference to it after it returns. It reports a frame without
/// redundancy, or one it cannot read, by returning `0`, never by throwing.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc6716.html#section-4.2.4 RFC 6716 section 4.2.4: Low Bit-Rate Redundancy (LBRR) Frames
@FunctionalInterface
public interface FecLookahead {
    /// The lookahead that finds no redundancy in any frame, the default: every missing frame is concealed.
    FecLookahead NONE = (frame, offset, length) -> 0;

    /// {@return how much audio before the frame the frame carries as redundancy, in RTP timestamp units of the
    /// stream, `0` when it carries none}
    ///
    /// The redundancy is taken to cover the audio immediately before the frame: a frame at timestamp `t` that returns
    /// `n` rebuilds the audio from `t - n` to `t`.
    ///
    /// @param frame  the buffer holding the frame, which the lookahead must not change
    /// @param offset the index of the frame's first byte
    /// @param length the frame's length in bytes
    int redundantTicks(ByteBuffer frame, int offset, int length);
}
