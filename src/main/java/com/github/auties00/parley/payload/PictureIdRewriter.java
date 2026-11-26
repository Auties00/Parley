package com.github.auties00.parley.payload;

import java.nio.ByteBuffer;

/// Keeps the picture id and `TL0PICIDX` of a forwarded VP8 or VP9 stream continuous while a forwarding unit switches
/// between source streams, such as simulcast layers, or leaves pictures out: the common type of [Vp8PayloadRewriter]
/// and [Vp9PayloadRewriter], so a forwarding unit can hold either one.
///
/// Each source's values are renumbered so its first picture follows the last one forwarded, and written back in the
/// width the payload carries them in. The RTP sequence number, timestamp and SSRC are the RTP layer's to rewrite.
///
/// {@snippet lang = java :
/// PictureIdRewriter rewriter = vp9 ? new Vp9PayloadRewriter() : new Vp8PayloadRewriter();
/// // on every forwarded packet, its payload as a writable buffer
/// rewriter.rewrite(payload);
/// // on every packet of a picture left out
/// rewriter.drop(payload);
/// // when switching to another simulcast layer, at its key frame
/// rewriter.switchSource();
/// }
///
/// A rewriter belongs to one forwarded stream and is not safe for concurrent use.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7741.html RFC 7741: RTP Payload Format for VP8 Video
/// @spec https://www.rfc-editor.org/rfc/rfc9628.html RFC 9628: RTP Payload Format for VP9 Video
/// @spec https://www.rfc-editor.org/rfc/rfc7667.html#section-3.7 RFC 7667 section 3.7: Selective Forwarding Middlebox
public abstract sealed class PictureIdRewriter permits Vp8PayloadRewriter, Vp9PayloadRewriter {
    /*
     * Each source's values are unwrapped, shifted by an offset chosen at the switch so the first output picture
     * follows the last one sent, and written back modulo the field's width. A picture the forwarding unit leaves out
     * is passed to dropPictureId, so the pictures after it move down to close its id.
     */

    /// The highest unwrapped input picture id of the current source, or `-1` before its first; it is congruent to
    /// the input ids modulo 128 whatever their width.
    private long newestPictureId = -1;

    /// The value subtracted from an unwrapped input picture id to give the 15-bit id the source sends for it, chosen
    /// when the source moves to 15-bit ids; a multiple of 128.
    private long longPictureIdBias;

    /// Whether the newest picture id of the current source had 15 bits rather than 7.
    private boolean longPictureIds;

    /// The unwrapper of the current source's `TL0PICIDX`.
    private Unwrapper tl0Indices = new Unwrapper(8);

    /// The offset added to the current source's unwrapped picture ids, or `null` before its first picture.
    private Long pictureIdOffset;

    /// The offset added to the current source's unwrapped `TL0PICIDX`, or `null` before its first.
    private Long tl0Offset;

    /// The highest unwrapped output picture id, or `-1` before the first.
    private long lastPictureId = -1;

    /// The highest unwrapped output `TL0PICIDX`, or `-1` before the first.
    private long lastTl0 = -1;

    /// The pictures of dropped runs remembered, so a late packet of a picture forwarded before them keeps its id.
    static final int MAX_DROP_RUNS = 64;

    /// The newest unwrapped input picture id forwarded or dropped since the switch, or [Long#MIN_VALUE] before one.
    private long newestInput = Long.MIN_VALUE;

    /// The first unwrapped input picture id of each remembered drop run, oldest first, in a ring of
    /// [#MAX_DROP_RUNS] starting at `dropStart`.
    private final long[] dropFrom = new long[MAX_DROP_RUNS];

    /// The picture id offset of the pictures before each remembered drop run.
    private final long[] dropOffset = new long[MAX_DROP_RUNS];

    /// The ring index of the oldest remembered drop run.
    private int dropStart;

    /// The number of remembered drop runs, at most [#MAX_DROP_RUNS].
    private int dropCount;

    /// Whether the newest input picture was dropped, so the drop of the picture after it extends its run.
    private boolean newestDropped;

    /// Creates a rewriter that starts with the first source's own numbering.
    PictureIdRewriter() {
    }

    /// Rewrites the picture id and `TL0PICIDX` of one forwarded payload in place, keeping their widths; a payload
    /// without them is left unchanged.
    ///
    /// @param payload the payload, from position to limit, writable; its position does not change
    /// @throws PayloadFormatException          if the payload descriptor is malformed
    /// @throws java.nio.ReadOnlyBufferException if the buffer is read-only and has a field to rewrite
    public abstract void rewrite(ByteBuffer payload) throws PayloadFormatException;

    /// Notes a payload of a picture the forwarding unit leaves out, such as one of a temporal layer it does not
    /// forward. Every packet of the picture may be passed; the payload is only read.
    ///
    /// @param payload the payload, from position to limit
    /// @throws PayloadFormatException if the payload descriptor is malformed
    public abstract void drop(ByteBuffer payload) throws PayloadFormatException;

    /// Marks that the next packets come from another source stream, such as another simulcast layer.
    ///
    /// The next picture id and `TL0PICIDX` written follow the last ones sent. A forwarding unit switches at a key frame
    /// of the new source and stops forwarding the old one; a late packet of the old source would be renumbered as
    /// part of the new one.
    public final void switchSource() {
        newestPictureId = -1;
        tl0Indices = new Unwrapper(8);
        pictureIdOffset = null;
        tl0Offset = null;
        newestInput = Long.MIN_VALUE;
        dropCount = 0;
        newestDropped = false;
    }

    /// {@return the output picture id of an input one}
    ///
    /// @param input     the input picture id
    /// @param longField whether the field has 15 bits rather than 7
    final int mapPictureId(int input, boolean longField) {
        var unwrapped = unwrapPictureId(input, longField);
        if (pictureIdOffset == null) {
            pictureIdOffset = lastPictureId < 0 ? input - unwrapped : lastPictureId + 1 - unwrapped;
        }
        if (unwrapped > newestInput) {
            newestInput = unwrapped;
            newestDropped = false;
        }
        var output = unwrapped + offsetOf(unwrapped);
        lastPictureId = Math.max(lastPictureId, output);
        return (int) Math.floorMod(output, longField ? 0x8000L : 0x80L);
    }

    /// Closes the id of a picture the forwarding unit leaves out: the pictures after it move down by one. Every packet
    /// of the picture may be passed; only a picture newer than every one forwarded or dropped since the switch is
    /// closed over, and one before the source's first forwarded picture is ignored.
    ///
    /// @param input     the input picture id
    /// @param longField whether the field has 15 bits rather than 7
    final void dropPictureId(int input, boolean longField) {
        if (pictureIdOffset == null) {
            return;
        }
        var unwrapped = unwrapPictureId(input, longField);
        if (unwrapped <= newestInput) {
            return;
        }
        if (!newestDropped || unwrapped != newestInput + 1) {
            if (dropCount == MAX_DROP_RUNS) {
                dropStart = (dropStart + 1) % MAX_DROP_RUNS;
                dropCount--;
            }
            var slot = (dropStart + dropCount) % MAX_DROP_RUNS;
            dropFrom[slot] = unwrapped;
            dropOffset[slot] = pictureIdOffset;
            dropCount++;
        }
        pictureIdOffset--;
        newestInput = unwrapped;
        newestDropped = true;
    }

    /// {@return the unwrapped value of an input picture id, taken as the nearest one to the newest}
    ///
    /// The width of the ids may change within a source (RFC 7741 section 4.2), and the low 7 bits of an id continue
    /// across the change, so the first 15-bit id after 7-bit ones is placed by its low 7 bits and later 15-bit ids by
    /// all 15.
    ///
    /// @param input     the input picture id
    /// @param longField whether the field has 15 bits rather than 7
    private long unwrapPictureId(int input, boolean longField) {
        long unwrapped;
        if (newestPictureId < 0) {
            unwrapped = (longField ? 0x8000L : 0x80L) + input;
            longPictureIdBias = 0;
        } else if (longField && longPictureIds) {
            unwrapped = newestPictureId + nearestDelta(input - (newestPictureId - longPictureIdBias), 0x8000L);
        } else {
            unwrapped = newestPictureId + nearestDelta(input - newestPictureId, 0x80L);
            if (longField) {
                longPictureIdBias = unwrapped - input;
            }
        }
        longPictureIds = longField;
        newestPictureId = Math.max(newestPictureId, unwrapped);
        return unwrapped;
    }

    /// {@return the difference `difference` modulo `modulus`, taken in `(-modulus / 2, modulus / 2]`}
    private static long nearestDelta(long difference, long modulus) {
        var delta = Math.floorMod(difference, modulus);
        return delta > modulus / 2 ? delta - modulus : delta;
    }

    /// {@return the offset of an unwrapped input picture id: the current one, or the one before the oldest drop run
    /// it precedes}
    private long offsetOf(long unwrapped) {
        var offset = (long) pictureIdOffset;
        for (var index = dropCount - 1; index >= 0; index--) {
            var slot = (dropStart + index) % MAX_DROP_RUNS;
            if (unwrapped >= dropFrom[slot]) {
                return offset;
            }
            offset = dropOffset[slot];
        }
        return offset;
    }

    /// {@return the output `TL0PICIDX` of an input one}
    final int mapTl0(int input) {
        var unwrapped = tl0Indices.unwrap(input);
        if (tl0Offset == null) {
            tl0Offset = lastTl0 < 0 ? 0 : lastTl0 + 1 - unwrapped;
        }
        var output = unwrapped + tl0Offset;
        lastTl0 = Math.max(lastTl0, output);
        return (int) Math.floorMod(output, 0x100L);
    }

    /// Writes a picture id back at an absolute offset.
    static void writePictureId(ByteBuffer payload, int offset, int value, boolean longField) {
        if (longField) {
            Payloads.putU16(payload, offset, 0x8000 | value);
        } else {
            payload.put(offset, (byte) value);
        }
    }
}
