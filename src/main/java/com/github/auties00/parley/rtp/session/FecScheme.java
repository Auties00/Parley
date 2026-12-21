package com.github.auties00.parley.rtp.session;

import java.nio.ByteBuffer;

/// A forward error correction scheme of the application's own, carried on a repair SSRC of its own
/// ([FecConfig.Custom]): XOR parity over another grouping than ULPFEC's and FlexFEC's, Reed-Solomon, a fountain code
/// such as RaptorQ, or a research scheme.
///
/// A send stream creates one [Encoder] per media SSRC and feeds it each media packet as it is written; at the end
/// of each frame (the packet with the marker bit) it flushes the encoder and sends each repair payload the encoder
/// emits in an RTP packet of the configuration's payload type on the repair SSRC, with sequence numbers of its own
/// and the frame's RTP timestamp. A receive stream creates one [Decoder] per media SSRC, feeds it each media packet
/// that arrives and each repair packet, and handles each packet the decoder rebuilds as a recovered packet: duplicates
/// and packets too old to place are dropped, and the rest are delivered in order, counted as recovered, and stop
/// the NACKs for their sequence numbers.
///
/// The packets an encoder protects are the whole RTP packets as the stream wrote them, header extensions included,
/// before the transport protects them; the values the session stamps as a packet leaves (the transport-wide sequence
/// number, the absolute send time, a [SendTimeStamper]'s element) are still zero then. A decoder is given the media
/// packets with those values zeroed again, and the transmission time offset and the pacer and network fields of
/// `video-timing` too, which a sender writes after computing its repair data, so the bytes match the ones protected.
/// A packet the decoder rebuilds carries zeros there.
///
/// {@snippet lang = java :
/// // One parity payload per frame, the XOR of the frame's packets; a real scheme also writes which packets it covers
/// final class ParityEncoder implements FecScheme.Encoder {
///     private final byte[] parity = new byte[1500];
///     private final ByteBuffer view = ByteBuffer.wrap(parity);
///     private int longest;
///
///     public void add(ByteBuffer packet, int offset, int length) {
///         ByteKernels.xor(parity, 0, packet, offset, Math.min(length, parity.length));
///         longest = Math.max(longest, length);
///     }
///
///     public void flush(FecScheme.Sink sink) {
///         if (longest > 0) {
///             sink.accept(view, 0, Math.min(longest, parity.length));   // copied before it returns
///             Arrays.fill(parity, (byte) 0);
///             longest = 0;
///         }
///     }
/// }
///
/// final class FrameParity implements FecScheme {
///     public Encoder newEncoder(long protectedSsrc, int protectionPercent) {
///         return new ParityEncoder();
///     }
///
///     public Decoder newDecoder(long protectedSsrc) {
///         return parityDecoder();                  // rebuilds one lost packet of each frame
///     }
/// }
///
/// SendStreamConfig sender = SendStreamConfig.bySsrc(0x1111, 96, 90_000)
///         .fec(new FecConfig.Custom(120, 0x2222, 100, new FrameParity()))
///         .build();
/// }
///
/// The byte kernels of [com.github.auties00.parley.kernel.ByteKernels], as above, give an XOR scheme the vectorized
/// loop the built-in schemes run.
///
/// # Threading
///
/// An encoder is called by one thread at a time: [Encoder#add(ByteBuffer, int, int)] with the session's lock held,
/// [Encoder#flush(Sink)] on the thread that sends the frame, without the session's lock for a frame the stream builds
/// from payloads, so a costly code runs without stalling the session's other streams, and with it for a forwarded
/// frame. A decoder is called on the transport's reader thread with the session's lock held. None may block, call
/// back into the session, or keep a buffer it is handed beyond the call.
///
/// @apiNote Experimental in 0.x.
/// @implSpec Each method reads or writes a buffer only through absolute gets and puts within the range it is given,
/// never moves its position or limit, and keeps no reference to it after returning: a buffer is valid only during the
/// call, so a scheme that needs the bytes later copies them. [Sink#accept(ByteBuffer, int, int)] copies the bytes
/// before it returns, so an encoder may write every repair payload into one buffer it reuses, and a decoder every
/// rebuilt packet. A scheme allocates nothing per media packet in the steady state, since the methods run for every
/// packet of the stream.
/// @see FecConfig.Custom
public interface FecScheme {
    /// {@return a new encoder for the media packets of `protectedSsrc`}
    ///
    /// A stream that moves to a new media SSRC (after a collision) creates a new encoder and drops the old one.
    ///
    /// @param protectedSsrc     the media SSRC, an unsigned 32-bit value
    /// @param protectionPercent the configuration's protection rate, the repair payloads per media packet in percent,
    ///                          `0..100`, which the scheme may read as it sees fit
    Encoder newEncoder(long protectedSsrc, int protectionPercent);

    /// {@return a new decoder for the media packets of `protectedSsrc`}
    ///
    /// A stream that follows a new media SSRC, or whose sender restarts its sequence numbers, creates a new decoder
    /// and drops the old one.
    ///
    /// @param protectedSsrc the media SSRC, an unsigned 32-bit value
    Decoder newDecoder(long protectedSsrc);

    /// Receives the bytes an encoder or a decoder produces; it copies them before returning.
    @FunctionalInterface
    interface Sink {
        /// Takes `length` bytes of `buffer` from the absolute index `offset`.
        ///
        /// @param buffer the bytes, heap, direct or read-only
        /// @param offset the absolute index of the first byte
        /// @param length the number of bytes
        /// @throws IndexOutOfBoundsException if the range is outside the buffer's limit
        void accept(ByteBuffer buffer, int offset, int length);
    }

    /// Computes the repair payloads of one stream's media packets.
    interface Encoder {
        /// Takes one media packet into the repair data of the current frame.
        ///
        /// @param packet the media packet, a heap buffer; valid only during the call
        /// @param offset the absolute index of its first byte, the RTP header's
        /// @param length its length, header and payload
        void add(ByteBuffer packet, int offset, int length);

        /// Ends the current frame: emits its repair payloads, each into `sink`, and starts the next one.
        ///
        /// A payload is the whole payload of a repair packet, the scheme's own header included; the stream writes
        /// the RTP header before it. An encoder that protects across frames may emit nothing for a frame and its
        /// payloads at a later flush.
        ///
        /// @param sink receives the repair payloads, in the order they are sent
        void flush(Sink sink);

        /// Learns the loss pattern the peer's NACKs show, before a flush: `bursty` when losses come in runs, so
        /// consecutive packets are better protected by different repair packets, rather than one at a time.
        ///
        /// @implSpec The default implementation does nothing.
        /// @param bursty whether losses come in runs
        default void lossPattern(boolean bursty) {
        }
    }

    /// Rebuilds lost media packets of one stream from the packets that arrived and the repair packets.
    interface Decoder {
        /// Takes a media packet that arrived, and emits into `recovered` every packet it now rebuilds.
        ///
        /// @param packet    the media packet, as protected, ending at the buffer's limit; valid only during the call
        /// @param offset    the absolute index of its first byte, the RTP header's
        /// @param length    its length, header, payload and padding
        /// @param recovered receives each whole RTP packet rebuilt
        void addMedia(ByteBuffer packet, int offset, int length, Sink recovered);

        /// Takes a repair packet that arrived, and emits into `recovered` every packet it now rebuilds.
        ///
        /// The RTP header of the repair packet precedes its payload, so a scheme reads there the repair sequence
        /// number (to notice lost repair packets) and the timestamp of the frame it protects.
        ///
        /// @param packet    the whole repair RTP packet without its padding: its RTP header from index `0`, its
        ///                  payload ending at the buffer's limit; valid only during the call
        /// @param offset    the absolute index of its payload, the scheme's own header, which is the RTP header's
        ///                  length
        /// @param length    the payload's length
        /// @param recovered receives each whole RTP packet rebuilt
        void addRepair(ByteBuffer packet, int offset, int length, Sink recovered);
    }
}
