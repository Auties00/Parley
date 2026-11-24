package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.RtpFormatException;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/// The layers a video sender has active across its simulcast streams and spatial layers, with the target bitrate of
/// each temporal layer and, optionally, the resolution and frame rate of each spatial layer: what a selective
/// forwarding unit needs to choose the layer it relays to each receiver before it switches.
///
/// A sender writes the same layers on each of its RTP streams, each copy naming the stream it travels on in
/// [#rtpStreamIndex()]. An allocation without active layers, a sender that has stopped every layer, is encoded as a
/// single zero byte, which has no room for the stream index, so it names stream `0`. The value is longer than 16
/// bytes once three layers carry their resolution, so it needs the two-byte header form (`a=extmap-allow-mixed`).
///
/// @param rtpStreamIndex the index of the RTP stream the value travels on, among the sender's simulcast streams in
///                       their signaled order, `0..3`; `0` without active layers
/// @param activeLayers   the active spatial layers, in ascending order of RTP stream index, then spatial id; empty
///                       when nothing is sent
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/video-layers-allocation00/README.md WebRTC: Video Layers Allocation
public record VideoLayersAllocation(int rtpStreamIndex, List<SpatialLayer> activeLayers) implements HeaderExtension {
    /// The RTP streams, the spatial layers of a stream and the temporal layers of a spatial layer the value can
    /// describe.
    public static final int MAX_LAYERS = 4;
    /// The largest target bitrate a parsed value may carry, in kilobits per second.
    public static final long MAX_BITRATE_KBPS = 1_000_000;

    /// Validates the layers and copies `activeLayers`.
    ///
    /// @throws IllegalArgumentException if the stream index is out of range or names a stream after the last one
    ///                                  with an active layer, if the layers are not in ascending order or repeat
    ///                                  one, or if some layers carry a resolution and others do not
    public VideoLayersAllocation {
        activeLayers = List.copyOf(Objects.requireNonNull(activeLayers, "activeLayers cannot be null"));
        if (rtpStreamIndex < 0 || rtpStreamIndex >= MAX_LAYERS) {
            throw new IllegalArgumentException("rtpStreamIndex must be in 0..3: " + rtpStreamIndex);
        }
        if (activeLayers.isEmpty()) {
            if (rtpStreamIndex != 0) {
                throw new IllegalArgumentException("an allocation without active layers names stream 0");
            }
        } else {
            if (rtpStreamIndex > activeLayers.getLast().rtpStreamIndex()) {
                throw new IllegalArgumentException("rtpStreamIndex " + rtpStreamIndex
                        + " is after the last stream with an active layer");
            }
            var resolved = activeLayers.getFirst().resolution().isPresent();
            for (var index = 0; index < activeLayers.size(); index++) {
                var layer = activeLayers.get(index);
                if (layer.resolution().isPresent() != resolved) {
                    throw new IllegalArgumentException("either every layer carries its resolution or none does");
                }
                if (index > 0 && order(activeLayers.get(index - 1)) >= order(layer)) {
                    throw new IllegalArgumentException("layers must ascend by stream index, then spatial id");
                }
            }
        }
    }

    /// One active spatial layer of one RTP stream.
    ///
    /// @param rtpStreamIndex     the index of the RTP stream carrying the layer, `0..3`
    /// @param spatialId          the spatial layer of that stream, `0..3`
    /// @param targetBitratesKbps the target bitrate of each temporal layer, in kilobits per second, `1..4` values
    ///                           each in `0..1000000`; each one includes the lower temporal layers and, in full
    ///                           SVC, the lower spatial layers, as a receiver of that layer needs them all
    /// @param resolution         the layer's resolution and frame rate, when the sender includes them
    public record SpatialLayer(int rtpStreamIndex, int spatialId, List<Long> targetBitratesKbps,
                               Optional<Resolution> resolution) {
        /// Validates the ranges and copies `targetBitratesKbps`.
        ///
        /// @throws IllegalArgumentException if an index or a bitrate is out of range, or there are no bitrates or
        ///                                  more than four
        public SpatialLayer {
            if (rtpStreamIndex < 0 || rtpStreamIndex >= MAX_LAYERS || spatialId < 0 || spatialId >= MAX_LAYERS) {
                throw new IllegalArgumentException("rtpStreamIndex and spatialId must be in 0..3");
            }
            targetBitratesKbps = List.copyOf(Objects.requireNonNull(targetBitratesKbps,
                    "targetBitratesKbps cannot be null"));
            if (targetBitratesKbps.isEmpty() || targetBitratesKbps.size() > MAX_LAYERS) {
                throw new IllegalArgumentException("a layer has 1..4 temporal layers: " + targetBitratesKbps.size());
            }
            for (var bitrate : targetBitratesKbps) {
                if (bitrate < 0 || bitrate > MAX_BITRATE_KBPS) {
                    throw new IllegalArgumentException("target bitrate out of 0..1000000 kbps: " + bitrate);
                }
            }
            Objects.requireNonNull(resolution, "resolution cannot be null");
        }
    }

    /// The resolution and frame rate of a spatial layer.
    ///
    /// @param width        the width in pixels, `1..65536`
    /// @param height       the height in pixels, `1..65536`
    /// @param maxFrameRate the highest frame rate in frames per second, `0..255`
    public record Resolution(int width, int height, int maxFrameRate) {
        /// Validates the ranges.
        ///
        /// @throws IllegalArgumentException if a value is out of range
        public Resolution {
            if (width < 1 || width > 0x10000 || height < 1 || height > 0x10000) {
                throw new IllegalArgumentException("width and height must be in 1..65536");
            }
            if (maxFrameRate < 0 || maxFrameRate > 255) {
                throw new IllegalArgumentException("maxFrameRate must be in 0..255: " + maxFrameRate);
            }
        }
    }

    /// Parses an element value.
    ///
    /// @param value the element value; the position is advanced past the bytes read
    /// @return the allocation
    /// @throws RtpFormatException if the value is empty, ends inside a field, carries a bitrate above
    ///                            [#MAX_BITRATE_KBPS], leaves bytes that are not five per layer, or describes
    ///                            layers this record rejects
    public static VideoLayersAllocation parse(ByteBuffer value) throws RtpFormatException {
        ExtensionCodec.require(value, 1, "video-layers-allocation");
        if (value.remaining() == 1 && value.get(value.position()) == 0) {
            value.get();
            return new VideoLayersAllocation(0, List.of());
        }
        var header = value.get() & 0xFF;
        var streamIndex = header >>> 6;
        var streams = 1 + ((header >>> 4) & 0x3);
        var masks = new int[MAX_LAYERS];
        masks[0] = header & 0xF;
        if (masks[0] != 0) {
            for (var stream = 1; stream < streams; stream++) {
                masks[stream] = masks[0];
            }
        } else {
            ExtensionCodec.require(value, 1, "video-layers-allocation spatial layer bitmasks");
            var pair = value.get() & 0xFF;
            masks[0] = pair >>> 4;
            masks[1] = pair & 0xF;
            if (streams > 2) {
                ExtensionCodec.require(value, 1, "video-layers-allocation spatial layer bitmasks");
                pair = value.get() & 0xFF;
                masks[2] = pair >>> 4;
                masks[3] = pair & 0xF;
            }
        }
        var layerCount = 0;
        for (var stream = 0; stream < streams; stream++) {
            layerCount += Integer.bitCount(masks[stream]);
        }
        if (layerCount == 0) {
            throw new RtpFormatException("video-layers-allocation without active layers in its long form");
        }
        ExtensionCodec.require(value, (layerCount + 3) / 4, "video-layers-allocation temporal layer counts");
        var streamOf = new int[layerCount];
        var spatialOf = new int[layerCount];
        var temporal = new int[layerCount];
        var current = 0;
        var layer = 0;
        for (var stream = 0; stream < streams; stream++) {
            for (var spatial = 0; spatial < MAX_LAYERS; spatial++) {
                if ((masks[stream] & (1 << spatial)) == 0) {
                    continue;
                }
                if (layer % 4 == 0) {
                    current = value.get() & 0xFF;
                }
                streamOf[layer] = stream;
                spatialOf[layer] = spatial;
                temporal[layer] = 1 + ((current >>> (6 - 2 * (layer % 4))) & 0x3);
                layer++;
            }
        }
        var bitrates = new ArrayList<List<Long>>(layerCount);
        for (var index = 0; index < layerCount; index++) {
            var rates = new Long[temporal[index]];
            for (var temporalId = 0; temporalId < rates.length; temporalId++) {
                rates[temporalId] = readLeb128(value);
            }
            bitrates.add(List.of(rates));
        }
        var resolutions = new Resolution[layerCount];
        if (value.hasRemaining()) {
            if (value.remaining() != 5 * layerCount) {
                throw new RtpFormatException("video-layers-allocation has " + value.remaining()
                        + " bytes after its bitrates, not five per layer");
            }
            for (var index = 0; index < layerCount; index++) {
                var width = ExtensionCodec.getUnsignedShort(value) + 1;
                var height = ExtensionCodec.getUnsignedShort(value) + 1;
                resolutions[index] = new Resolution(width, height, value.get() & 0xFF);
            }
        }
        var layers = new ArrayList<SpatialLayer>(layerCount);
        for (var index = 0; index < layerCount; index++) {
            layers.add(new SpatialLayer(streamOf[index], spatialOf[index], bitrates.get(index),
                    Optional.ofNullable(resolutions[index])));
        }
        try {
            return new VideoLayersAllocation(streamIndex, layers);
        } catch (IllegalArgumentException exception) {
            throw new RtpFormatException("invalid video-layers-allocation: " + exception.getMessage());
        }
    }

    /// {@return an unsigned LEB128 value read from `value`, refusing one above [#MAX_BITRATE_KBPS]}
    private static long readLeb128(ByteBuffer value) throws RtpFormatException {
        var result = 0L;
        for (var shift = 0; ; shift += 7) {
            if (shift == 70) {
                throw new RtpFormatException("video-layers-allocation bitrate longer than ten bytes");
            }
            if (!value.hasRemaining()) {
                throw new RtpFormatException("video-layers-allocation bitrate ends early");
            }
            var next = value.get() & 0xFF;
            // Seven bits past the 21st already exceed the limit, and would overflow past the 63rd
            if (shift > 21 && (next & 0x7F) != 0) {
                throw new RtpFormatException("video-layers-allocation bitrate above 1000000 kbps");
            }
            result |= (long) (next & 0x7F) << shift;
            if (result > MAX_BITRATE_KBPS) {
                throw new RtpFormatException("video-layers-allocation bitrate above 1000000 kbps");
            }
            if ((next & 0x80) == 0) {
                return result;
            }
        }
    }

    private static int leb128Length(long value) {
        var length = 1;
        while (value >= 0x80) {
            value >>>= 7;
            length++;
        }
        return length;
    }

    private static int order(SpatialLayer layer) {
        return layer.rtpStreamIndex() * MAX_LAYERS + layer.spatialId();
    }

    /// {@return the spatial layer bitmask of each RTP stream up to the last one with an active layer}
    private int[] masks() {
        var masks = new int[activeLayers.getLast().rtpStreamIndex() + 1];
        for (var layer : activeLayers) {
            masks[layer.rtpStreamIndex()] |= 1 << layer.spatialId();
        }
        return masks;
    }

    private static boolean same(int[] masks) {
        for (var mask : masks) {
            if (mask != masks[0]) {
                return false;
            }
        }
        return true;
    }

    @Override
    public URI uri() {
        return HeaderExtensionUris.VIDEO_LAYERS_ALLOCATION;
    }

    @Override
    public int encodedLength() {
        if (activeLayers.isEmpty()) {
            return 1;
        }
        var masks = masks();
        var length = 1 + (same(masks) ? 0 : masks.length > 2 ? 2 : 1) + (activeLayers.size() + 3) / 4;
        for (var layer : activeLayers) {
            for (var bitrate : layer.targetBitratesKbps()) {
                length += leb128Length(bitrate);
            }
        }
        if (activeLayers.getFirst().resolution().isPresent()) {
            length += 5 * activeLayers.size();
        }
        return length;
    }

    @Override
    public void writeTo(ByteBuffer destination) {
        ExtensionCodec.checkRoom(destination, encodedLength());
        if (activeLayers.isEmpty()) {
            destination.put((byte) 0);
            return;
        }
        var masks = masks();
        var header = rtpStreamIndex << 6 | (masks.length - 1) << 4;
        if (same(masks)) {
            destination.put((byte) (header | masks[0]));
        } else {
            destination.put((byte) header);
            destination.put((byte) (masks[0] << 4 | (masks.length > 1 ? masks[1] : 0)));
            if (masks.length > 2) {
                destination.put((byte) (masks[2] << 4 | (masks.length > 3 ? masks[3] : 0)));
            }
        }
        var packed = 0;
        for (var index = 0; index < activeLayers.size(); index++) {
            packed |= (activeLayers.get(index).targetBitratesKbps().size() - 1) << (6 - 2 * (index % 4));
            if (index % 4 == 3 || index == activeLayers.size() - 1) {
                destination.put((byte) packed);
                packed = 0;
            }
        }
        for (var layer : activeLayers) {
            for (var bitrate : layer.targetBitratesKbps()) {
                var rest = (long) bitrate;
                while (rest >= 0x80) {
                    destination.put((byte) (rest & 0x7F | 0x80));
                    rest >>>= 7;
                }
                destination.put((byte) rest);
            }
        }
        for (var layer : activeLayers) {
            if (layer.resolution().isPresent()) {
                var resolution = layer.resolution().get();
                ExtensionCodec.putShort(destination, resolution.width() - 1);
                ExtensionCodec.putShort(destination, resolution.height() - 1);
                destination.put((byte) resolution.maxFrameRate());
            }
        }
    }
}
