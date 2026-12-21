package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.RtpFormatException;

import java.net.URI;
import java.nio.ByteBuffer;

/// A [CustomHeaderExtension] for tests: a 16-bit frame counter, with the codec that parses it in place.
///
/// @param value the counter, `0..65535`
public record FrameCounter(int value) implements CustomHeaderExtension {
    /// The URI of the extension.
    public static final URI URI = java.net.URI.create("urn:example:params:rtp-hdrext:frame-counter");

    @Override
    public URI uri() {
        return URI;
    }

    @Override
    public int encodedLength() {
        return 2;
    }

    @Override
    public void writeTo(ByteBuffer destination) {
        destination.put((byte) (value >>> 8)).put((byte) value);
    }

    /// The codec of [FrameCounter], which counts its calls.
    public static final class Codec implements HeaderExtensionCodec<FrameCounter> {
        /// The values parsed so far.
        public int parses;

        @Override
        public URI uri() {
            return URI;
        }

        @Override
        public FrameCounter parse(ByteBuffer buffer, int offset, int length) throws RtpFormatException {
            parses++;
            if (length != 2) {
                throw new RtpFormatException("a frame counter is two bytes: " + length);
            }
            return new FrameCounter((buffer.get(offset) & 0xFF) << 8 | buffer.get(offset + 1) & 0xFF);
        }
    }
}
