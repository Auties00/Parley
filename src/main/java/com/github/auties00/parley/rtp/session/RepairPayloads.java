package com.github.auties00.parley.rtp.session;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/// Collects the repair payloads a custom FEC encoder emits at the end of a frame, each copied into a new heap buffer
/// with room around it, so the stream writes its packet around the payload in place, as it does for the built-in
/// schemes' payloads.
final class RepairPayloads implements FecScheme.Sink {
    /// The spare bytes before each payload, the buffer's position.
    private final int headroom;
    /// The spare bytes after each payload, between the buffer's limit and its capacity.
    private final int tailroom;
    /// The payloads emitted, `null` before the first.
    private List<ByteBuffer> payloads;

    private RepairPayloads(int headroom, int tailroom) {
        this.headroom = headroom;
        this.tailroom = tailroom;
    }

    /// {@return the repair payloads `encoder` emits for the frame it ends, in order; empty when it emits none}
    ///
    /// @param headroom the spare bytes left before each payload
    /// @param tailroom the spare bytes left after each payload
    static List<ByteBuffer> flush(FecScheme.Encoder encoder, int headroom, int tailroom) {
        var sink = new RepairPayloads(headroom, tailroom);
        encoder.flush(sink);
        return sink.payloads == null ? List.of() : sink.payloads;
    }

    @Override
    public void accept(ByteBuffer buffer, int offset, int length) {
        Objects.checkFromIndexSize(offset, length, buffer.limit());
        var bytes = new byte[headroom + length + tailroom];
        buffer.get(offset, bytes, headroom, length);
        if (payloads == null) {
            payloads = new ArrayList<>(2);
        }
        payloads.add(ByteBuffer.wrap(bytes, headroom, length));
    }
}
