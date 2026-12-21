package com.github.auties00.parley.rtp.session;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Objects;

/// The receive side of a custom FEC scheme for one media SSRC: its decoder, the scratch buffer every packet it is
/// given is copied into, and the packets it rebuilt from the last packet.
///
/// Each packet is handed to the decoder as a writable heap buffer, so a scheme's XOR takes the vectorized kernels,
/// and a media packet with the values a sender stamps after computing its repair data zeroed, as they were when they
/// were protected; the copy into the reused scratch buffer allocates nothing. Not thread-safe: the owning stream
/// calls it under the session lock.
final class CustomFecReception implements FecScheme.Sink {
    /// The scratch buffer's first size, a packet of the usual MTU.
    private static final int INITIAL_SCRATCH = 1500;

    private final FecScheme.Decoder decoder;
    /// The array every packet given to the decoder is copied into, grown on demand.
    private byte[] scratch = new byte[INITIAL_SCRATCH];
    /// A writable view of [#scratch], replaced when it grows.
    private ByteBuffer scratchView = ByteBuffer.wrap(scratch);
    /// The whole packets the decoder rebuilt from the packet last given to it, each a new array.
    private final ArrayList<byte[]> recovered = new ArrayList<>(2);

    /// Wraps a decoder of the scheme.
    CustomFecReception(FecScheme.Decoder decoder) {
        this.decoder = Objects.requireNonNull(decoder, "the FEC scheme returned no decoder");
    }

    /// {@return the scratch array with room for `length` bytes, which [#addMedia(int)] and [#addRepair(int, int)] hand
    /// to the decoder}
    byte[] scratch(int length) {
        if (scratch.length < length) {
            scratch = new byte[Math.max(length, scratch.length * 2)];
            scratchView = ByteBuffer.wrap(scratch);
        }
        return scratch;
    }

    /// Hands the media packet the first `length` bytes of the scratch array hold to the decoder.
    ///
    /// @return how many packets it rebuilt, [#recovered(int)] from `0`
    int addMedia(int length) {
        recovered.clear();
        scratchView.limit(length);
        decoder.addMedia(scratchView, 0, length, this);
        return recovered.size();
    }

    /// Hands the repair packet the first `length` bytes of the scratch array hold, header and payload without its
    /// padding, to the decoder, its payload from `headerLength`.
    ///
    /// @return how many packets it rebuilt, [#recovered(int)] from `0`
    int addRepair(int headerLength, int length) {
        recovered.clear();
        scratchView.limit(length);
        decoder.addRepair(scratchView, headerLength, length - headerLength, this);
        return recovered.size();
    }

    /// {@return the `index`-th packet the last call rebuilt, an array the caller may keep}
    byte[] recovered(int index) {
        return recovered.get(index);
    }

    /// Forgets the packets the last call rebuilt.
    void clearRecovered() {
        recovered.clear();
    }

    @Override
    public void accept(ByteBuffer buffer, int offset, int length) {
        Objects.checkFromIndexSize(offset, length, buffer.limit());
        var packet = new byte[length];
        buffer.get(offset, packet);
        recovered.add(packet);
    }
}
