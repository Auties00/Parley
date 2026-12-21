package com.github.auties00.parley.rtp.session;

import java.nio.ByteBuffer;

/// Writes the value of one header extension element of a send stream at the moment each packet leaves, as the session
/// does for the transport-wide sequence number and the absolute send time: an element whose value depends on when the
/// packet is sent rather than when it was built, such as a vendor send timestamp, a pacing marker or the state of a
/// bandwidth estimator.
///
/// The element is the one of the URI the stream's extensions name as stamped
/// ([com.github.auties00.parley.rtp.extension.HeaderExtensionMap#withStampedUri(java.net.URI)]). A stream configured
/// with a stamper ([SendStreamConfig.Builder#stamper(SendTimeStamper)]) reserves the element, zeroed and first in the
/// block, when it writes each packet, [#reservedLength(boolean, boolean)] bytes long; the session calls
/// [#stamp(ByteBuffer, int, int, long, int, long, boolean)] when the packet leaves the scheduler (the pacer's egress),
/// before the transport protects it, so the value is covered by SRTP like every other header byte. Repair data (FEC)
/// is computed with the element zeroed, and a receive stream whose extensions name the same stamped URI reads it as
/// zero when it recovers a packet, so a recovered packet carries zeros there rather than a corrupt value.
///
/// {@snippet lang = java :
/// SendTimeStamper sendMillis = new SendTimeStamper() {
///     public int reservedLength(boolean frameStart, boolean keyFrame) {
///         return 4;
///     }
///
///     public void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
///                       boolean retransmission) {
///         packet.putInt(offset, (int) (sendNanos / 1_000_000));
///     }
/// };
/// }
///
/// # Threading
///
/// [#stamp(ByteBuffer, int, int, long, int, long, boolean)] is called under the session's send lock, in the order the
/// packets of the whole session are stamped, on the thread that sends the packet: the pacer's, or the sender's when
/// the scheduler sends at once. [#reservedLength(boolean, boolean)] is called while a packet is built, under the
/// session's lock. Neither may block, call back into the session, or throw.
///
/// @implSpec [#stamp(ByteBuffer, int, int, long, int, long, boolean)] writes, with absolute puts in network byte order
/// whatever the buffer's order, only the `length` bytes from `offset`, never moves the buffer's position or limit and
/// keeps no reference to it after returning; the buffer is the packet about to be protected. It allocates nothing,
/// since it runs for every packet. [#reservedLength(boolean, boolean)] returns `0` for no element in the packet, or
/// a length the stream's element form can carry: `1..16` in the one-byte form, `1..255` in the two-byte one; a
/// length the form cannot carry leaves the element out of the packet.
///
/// @see SendStreamConfig#stamper()
public interface SendTimeStamper {
    /// The stamper of a stream without one: it reserves nothing and writes nothing.
    SendTimeStamper NONE = new SendTimeStamper() {
        @Override
        public int reservedLength(boolean frameStart, boolean keyFrame) {
            return 0;
        }

        @Override
        public void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
                          boolean retransmission) {
        }

        @Override
        public String toString() {
            return "SendTimeStamper.NONE";
        }
    };

    /// {@return how many bytes the element takes in the packet being built, `0` to leave it out}
    ///
    /// A retransmission over RTX keeps the length of the element in the packet it repairs and does not ask; a padding
    /// packet, a repair packet and a forwarded packet are built as neither a frame start nor a key frame.
    ///
    /// @param frameStart whether the packet is the first of its frame
    /// @param keyFrame   whether the packet belongs to a key frame
    int reservedLength(boolean frameStart, boolean keyFrame);

    /// Writes the element value of a packet about to be sent.
    ///
    /// A retransmission on the stream's media SSRC goes out with the bytes it was first sent with, under its original
    /// SRTP index, so it is not stamped again; `retransmission` is `true` for a copy sent on another SSRC (RTX, and
    /// the padding made of such copies).
    ///
    /// @param packet         the plain packet, writable
    /// @param offset         the absolute index of the first byte of the element value
    /// @param length         the value's length, the one [#reservedLength(boolean, boolean)] returned
    /// @param ssrc           the SSRC the packet is sent on, an unsigned 32-bit value
    /// @param sequence       the packet's RTP sequence number, `0..65535`
    /// @param sendNanos      the [com.github.auties00.parley.net.MonotonicClock#nanos()] of the session at which it
    ///                       leaves, the instant the session also stamps as its absolute send time
    /// @param retransmission whether the packet repeats one already sent, on another SSRC
    void stamp(ByteBuffer packet, int offset, int length, long ssrc, int sequence, long sendNanos,
               boolean retransmission);
}
