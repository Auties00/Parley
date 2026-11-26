package com.github.auties00.parley.payload;

import java.nio.ByteBuffer;

/// Rewrites the picture id and `TL0PICIDX` of forwarded VP9 payloads so a receiver sees one continuous stream while
/// a forwarding unit switches between simulcast streams.
///
/// The layer frames of one picture share a picture id, so they keep sharing the rewritten one. Flexible-mode
/// reference differences and the picture group of non-flexible mode are relative, so they need no rewriting; for the
/// same reason the ids of pictures a forwarding unit leaves out are not closed: a reference difference spanning a
/// dropped picture would then name the wrong one, while a receiver reading the differences expects the gaps, and
/// [#drop(ByteBuffer)] only checks the payload. The RTP sequence number, timestamp and SSRC are the RTP layer's to
/// rewrite.
///
/// A rewriter belongs to one forwarded stream and is not safe for concurrent use.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9628.html RFC 9628: RTP Payload Format for VP9 Video
/// @spec https://www.rfc-editor.org/rfc/rfc7667.html#section-3.7 RFC 7667 section 3.7: Selective Forwarding Middlebox
public final class Vp9PayloadRewriter extends PictureIdRewriter {
    /// Creates a rewriter that starts with the first source's own numbering.
    public Vp9PayloadRewriter() {
    }

    /// Rewrites the picture id and `TL0PICIDX` of one payload in place, keeping their widths; a payload without them
    /// is left unchanged.
    ///
    /// @param payload the VP9 payload, from position to limit, writable; its position does not change
    /// @throws PayloadFormatException          if the payload descriptor is malformed
    /// @throws java.nio.ReadOnlyBufferException if the buffer is read-only and has a field to rewrite
    @Override
    public void rewrite(ByteBuffer payload) throws PayloadFormatException {
        var descriptor = Vp9Descriptor.parse(payload);
        var offset = payload.position() + 1;
        if (descriptor.pictureId() != Vp9Descriptor.ABSENT) {
            var longField = descriptor.longPictureId();
            writePictureId(payload, offset, mapPictureId(descriptor.pictureId(), longField), longField);
            offset += longField ? 2 : 1;
        }
        if (descriptor.tl0PicIndex() != Vp9Descriptor.ABSENT) {
            payload.put(offset + 1, (byte) mapTl0(descriptor.tl0PicIndex()));
        }
    }

    /// Checks the payload of a picture the forwarding unit leaves out and leaves the numbering as it is: the ids of
    /// dropped VP9 pictures stay open, since the reference differences of the pictures forwarded after them span
    /// them.
    ///
    /// @param payload the VP9 payload, from position to limit; it is only read
    /// @throws PayloadFormatException if the payload descriptor is malformed
    @Override
    public void drop(ByteBuffer payload) throws PayloadFormatException {
        Vp9Descriptor.parse(payload);
    }
}
