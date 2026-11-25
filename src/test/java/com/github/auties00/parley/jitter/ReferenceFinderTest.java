package com.github.auties00.parley.jitter;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.payload.PayloadFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the temporal layering rule of [ReferenceFinder] against a reference model on boxed maps, over long VP8 and
/// VP9 streams with lost and reordered frames that run past the groups and layer frames the finder keeps, and checks
/// that [ReferenceFinder#resolved] agrees with [ReferenceFinder#references] on a set of released ids.
@DisplayName("ReferenceFinder")
class ReferenceFinderTest {
    /// The layering rule over boxed maps: the base layer frame of each group by `group * 8 + spatial`, trimmed to
    /// the 512 newest keys, the 64 newest frames of each layer, and every frame id seen.
    private static final class Model {
        private final Map<Long, Long> baseFrames = new HashMap<>();
        private final Set<Long> seen = new HashSet<>();
        private final Map<Integer, TreeMap<Long, Long>> layerFrames = new HashMap<>();

        void remember(long group, int temporal, int spatial, long id) {
            seen.add(id);
            if (group >= 0 && temporal == 0) {
                baseFrames.merge(group * 8 + spatial, id, Math::max);
            }
            var frames = layerFrames.computeIfAbsent(temporal * 8 + spatial, key -> new TreeMap<>());
            frames.put(id, group);
            while (frames.size() > 64) {
                frames.pollFirstEntry();
            }
            if (baseFrames.size() > 512) {
                baseFrames.remove(Collections.min(baseFrames.keySet()));
            }
        }

        Optional<List<Long>> references(long id, ReferenceFinder.Rule.Layered rule) {
            var result = new ArrayList<Long>();
            if (rule.lower() != ReferenceFinder.NONE) {
                result.add(rule.lower());
            }
            if (rule.temporalId() == 0) {
                var base = baseFrames.get((rule.group() - 1) * 8 + rule.spatialId());
                if (base == null) {
                    return Optional.empty();
                }
                result.add(base);
                return Optional.of(result);
            }
            var base = baseFrames.get(rule.group() * 8 + rule.spatialId());
            if (base == null) {
                return Optional.empty();
            }
            result.add(base);
            if (rule.baseOnly()) {
                return Optional.of(result.stream().distinct().filter(value -> value < id).toList());
            }
            for (var layer = 1; layer < rule.temporalId(); layer++) {
                latest(layer, rule.spatialId(), id, rule.group(), rule.group()).ifPresent(result::add);
            }
            if (!rule.layerSync()) {
                var previous = latest(rule.temporalId(), rule.spatialId(), id, rule.group() - 1, rule.group());
                previous.ifPresent(result::add);
                // Every picture of the layer between the earliest reference and the frame must have been seen; with
                // no frame of the layer since the previous group began, from that group's base layer frame
                var start = previous.isPresent() ? base
                        : Math.min(base, baseFrames.getOrDefault((rule.group() - 1) * 8 + rule.spatialId(), base));
                var earliest = result.stream().filter(value -> value != rule.lower() && value < id)
                        .reduce(start, Math::min);
                var from = Math.max(earliest, id - (long) rule.step() * ReferenceFinder.SEEN_FRAMES) + rule.step();
                for (var picture = from; picture < id; picture += rule.step()) {
                    if (!seen.contains(picture)) {
                        return Optional.empty();
                    }
                }
            }
            return Optional.of(result.stream().distinct().filter(value -> value < id).toList());
        }

        private Optional<Long> latest(int temporal, int spatial, long id, long minGroup, long maxGroup) {
            var frames = layerFrames.get(temporal * 8 + spatial);
            if (frames == null) {
                return Optional.empty();
            }
            for (var entry : frames.headMap(id, false).descendingMap().entrySet()) {
                if (entry.getValue() >= minGroup && entry.getValue() <= maxGroup) {
                    return Optional.of(entry.getKey());
                }
                if (entry.getValue() < minGroup) {
                    break;
                }
            }
            return Optional.empty();
        }
    }

    /// One layer frame of the generated stream.
    private record Layer(int picture, int tl0, int temporal, int spatial, boolean sync, boolean lower) {
    }

    @ParameterizedTest(name = "{0}, {1} spatial layers, seed {2}")
    @CsvSource({"vp8, 1, 1", "vp8, 1, 2", "vp9, 1, 3", "vp9, 3, 4", "vp9, 3, 5"})
    @DisplayName("names the same layered references as the boxed model past the groups it keeps")
    void matchesModel(String codec, int spatialLayers, long seed) {
        var vp8 = codec.equals("vp8");
        var random = FuzzInputs.random(seed);
        var pattern = new int[]{0, 2, 1, 2};
        var layers = new ArrayList<Layer>();
        var tl0 = 0;
        // 40,000 pictures are 10,000 groups, far past the 512 the finder keeps per spatial layer, and wrap the
        // 15-bit picture id
        var pictures = 40_000;
        for (var picture = 0; picture < pictures; picture++) {
            var temporal = pattern[picture % pattern.length];
            if (temporal == 0 && picture > 0) {
                tl0++;
            }
            for (var spatial = 0; spatial < spatialLayers; spatial++) {
                layers.add(new Layer(picture, tl0 & 0xFF, temporal, spatial, random.nextInt(5) == 0,
                        spatial > 0 && random.nextBoolean()));
            }
        }
        // The first picture stays first; later layer frames are lost or moved up to three places
        var order = new ArrayList<>(layers.subList(spatialLayers, layers.size()));
        order.removeIf(layer -> random.nextInt(20) == 0);
        for (var index = 0; index + 1 < order.size(); index++) {
            if (random.nextInt(4) == 0) {
                Collections.swap(order, index, Math.min(order.size() - 1, index + 1 + random.nextInt(3)));
            }
        }
        order.addAll(0, layers.subList(0, spatialLayers));
        var finder = new ReferenceFinder(PayloadFormat.of(vp8 ? Codec.vp8() : Codec.vp9()), sequence -> false);
        var model = new Model();
        var groups = new Unwrapper(8);
        var released = new BoundedLongSet(4096);
        var layered = 0;
        for (var index = 0; index < order.size(); index++) {
            var layer = order.get(index);
            var key = layer.picture() == 0;
            var identity = finder.identify(frame(vp8, layer, key), index, index);
            var group = groups.unwrap(layer.tl0());
            model.remember(group, key ? 0 : layer.temporal(), layer.spatial(), identity.id());
            var references = finder.references(identity);
            if (identity.rule() instanceof ReferenceFinder.Rule.Layered rule) {
                layered++;
                assertEquals(group, rule.group(), "frame " + index);
                assertEquals(model.references(identity.id(), rule), references, "frame " + index);
            }
            assertEquals(references.isPresent() && references.get().stream().allMatch(released::contains),
                    finder.resolved(identity, released), "frame " + index);
            if (random.nextInt(3) != 0) {
                released.add(identity.id());
            }
        }
        assertTrue(layered > order.size() / 2, "the stream follows the layering rule");
    }

    /// {@return a single-byte frame of a layer, VP8 with `TL0PICIDX` and `TID` or non-flexible VP9}
    private static EncodedFrame frame(boolean vp8, Layer layer, boolean key) {
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[]{1}), layer.picture() * 3000L, key);
        if (vp8) {
            return frame.withMetadata(Vp8FrameMetadata.ofTemporalLayer(layer.temporal(), layer.sync())
                    .withPictureId(layer.picture() & 0x7FFF, layer.tl0()));
        }
        return frame.withMetadata(new Vp9FrameMetadata(OptionalInt.of(layer.picture() & 0x7FFF), 15,
                OptionalInt.of(layer.tl0()), OptionalInt.of(layer.spatial()), OptionalInt.of(layer.temporal()),
                layer.sync(), layer.lower(), !key, false, false, List.of(), Optional.empty(), true, Optional.empty(),
                OptionalLong.empty(), List.of()));
    }
}
