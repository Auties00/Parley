package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;

import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.OptionalInt;

/// The AV1 payload format of the AOMedia AV1 RTP specification.
///
/// A frame is a temporal unit in low-overhead bitstream format (every OBU with its size field), in and out; with a
/// negotiated dependency descriptor (see [DepacketizerConfig]) the depacketizer delivers the frame of each layer
/// separately, with its frame id and dependencies. The packetizer removes temporal delimiters and OBU sizes as the
/// specification asks, and writes the dependency descriptor when [PacketizerConfig#dependencyDescriptor()] says the
/// session negotiated it; the depacketizer restores the sizes and the temporal delimiter at the start of each
/// temporal unit.
///
/// @param codec the codec, `video/AV1`
/// @spec https://aomediacodec.github.io/av1-rtp-spec/ RTP Payload Format For AV1 (v1.0.0)
public record Av1Format(Codec codec) implements PayloadFormat {
    /// Creates the format.
    ///
    /// @param codec the codec
    /// @throws IllegalArgumentException if the codec is not `video/AV1`
    public Av1Format {
        Objects.requireNonNull(codec, "codec cannot be null");
        if (!codec.mimeType().equalsIgnoreCase("video/AV1")) {
            throw new IllegalArgumentException("not video/AV1: " + codec);
        }
    }

    /// {@return the `profile`, `0` (Main) when absent or malformed}
    public int profile() {
        try {
            return Integer.parseInt(codec.formatParameter("profile").orElse("0").strip());
        } catch (NumberFormatException exception) {
            return 0;
        }
    }

    @Override
    public Packetizer packetizer(PacketizerConfig config) {
        return new Av1Packetizer(Objects.requireNonNull(config, "config cannot be null"));
    }

    @Override
    public Depacketizer depacketizer(DepacketizerConfig config) {
        return VideoDepacketizer.of(new Av1Depacketizer(codec),
                Objects.requireNonNull(config, "config cannot be null"));
    }

    /// {@return whether the payload starts a new coded video sequence (`N`) or begins with a sequence header OBU,
    /// ignoring the temporal delimiters before it; `false` for a malformed payload}
    ///
    /// @param payload the payload
    @Override
    public boolean isKeyFrame(ByteBuffer payload) {
        if (!isWellFormed(payload)) {
            return false;
        }
        var start = payload.position();
        var header = payload.get(start) & 0xFF;
        if ((header & 0x08) != 0) {
            return true;
        }
        if ((header & 0x80) != 0) {
            return false;
        }
        var count = (header >>> 4) & 0x03;
        var limit = payload.limit();
        var offset = start + 1;
        var index = 0;
        while (true) {
            var last = count != 0 && index == count - 1;
            int length;
            if (last) {
                length = limit - offset;
            } else {
                long field;
                try {
                    field = Obus.readLeb128(payload, offset, limit);
                } catch (PayloadFormatException exception) {
                    return false;
                }
                offset += Obus.leb128Width(field);
                length = (int) Obus.leb128Value(field);
            }
            var type = (payload.get(offset) >>> 3) & 0x0F;
            if (type != Obus.TEMPORAL_DELIMITER || last || offset + length >= limit) {
                return type == Obus.SEQUENCE_HEADER;
            }
            offset += length;
            index++;
        }
    }

    /// {@return whether the aggregation header and OBU elements of a payload are valid}
    ///
    /// The payload holds at least two bytes, does not set `N` on a continuation packet, and holds `W` elements (any
    /// number when `W` is `0`), none of them empty or overrunning the payload; the depacketizer rejects any other.
    ///
    /// @param payload the payload, from position to limit; not moved
    private static boolean isWellFormed(ByteBuffer payload) {
        if (payload.remaining() < 2) {
            return false;
        }
        var start = payload.position();
        var limit = payload.limit();
        var header = payload.get(start) & 0xFF;
        if ((header & 0x08) != 0 && (header & 0x80) != 0) {
            return false;
        }
        var count = (header >>> 4) & 0x03;
        var found = 0;
        var offset = start + 1;
        while (offset < limit) {
            long length;
            if (count != 0 && found == count - 1) {
                length = limit - offset;
            } else {
                long field;
                try {
                    field = Obus.readLeb128(payload, offset, limit);
                } catch (PayloadFormatException exception) {
                    return false;
                }
                offset += Obus.leb128Width(field);
                length = Obus.leb128Value(field);
                if (length > limit - offset) {
                    return false;
                }
            }
            if (length == 0) {
                return false;
            }
            found++;
            offset += (int) length;
        }
        return found != 0 && (count == 0 || found == count);
    }

    /// {@return an empty optional: video payloads span no timestamp range}
    ///
    /// @param payload the payload
    @Override
    public OptionalInt timestampDuration(ByteBuffer payload) {
        Objects.requireNonNull(payload, "payload cannot be null");
        return OptionalInt.empty();
    }
}
