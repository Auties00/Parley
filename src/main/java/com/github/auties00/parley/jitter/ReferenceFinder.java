package com.github.auties00.parley.jitter;

import com.github.auties00.parley.collect.SortedLongMap;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.media.Vp9ScalabilityStructure;
import com.github.auties00.parley.payload.PayloadFormat;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.function.LongPredicate;

/// Assigns each assembled video frame a frame id and finds the frames it references, per payload format.
///
/// | Frames | Id | References |
/// |---|---|---|
/// | with a frame id from the dependency descriptor | the descriptor's frame number | the descriptor's |
/// | VP8 with a picture id | the picture id unwrapped modulo `2^7` or `2^15`, as its field width says | the previous picture; with temporal layers, the base layer frame of the previous (layer 0) or same (higher layers) `TL0PICIDX` group, the latest lower-layer frame of the group and, without `Y`, the previous frame of the same layer, which waits for every picture between its earliest reference (the base layer frame of the previous group when no frame of its layer was seen since then) and itself, since a missing one may be a reference |
/// | VP9 with a picture id | the picture id unwrapped modulo `2^7` or `2^15`, as its field width says, times 8 plus the spatial layer | the `P_DIFF` pictures in flexible mode; in non-flexible mode the reference differences of the picture's entry in the group of pictures of the latest scalability structure, else the temporal layering rule of VP8, per spatial layer; the lower spatial layer of the picture with `D` |
/// | the passthrough format | the unwrapped last sequence number | none: frames are independent |
/// | everything else (H.264, H.265, AV1 without descriptor, VP8 without picture id) | the unwrapped last sequence number | the frame that ends right before it, past the sequence numbers that carried no media, so frames decode strictly in sequence |
///
/// A key frame references nothing. References that cannot be named yet (a base layer frame never seen) leave the
/// frame unresolved until they can or the frame times out.
///
/// Ids from picture ids and descriptor frame numbers are shifted by an offset that [#rebase] sets when a sender's
/// numbering restarts below the frames already released, so every id the finder hands out after it stays above them.
///
/// The layer state is primitive and bounded: the base layer frames of the latest [#BASE_GROUPS] `TL0PICIDX` groups
/// per spatial layer, and the latest [#LAYER_FRAMES] frames per temporal and spatial layer, so a layered stream
/// boxes nothing and scans nothing per frame however long it runs.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7741.html RFC 7741: RTP Payload Format for VP8 Video
/// @spec https://www.rfc-editor.org/rfc/rfc9628.html RFC 9628: RTP Payload Format for VP9 Video
final class ReferenceFinder {
    /// The number of spatial layers a VP9 frame id leaves room for.
    private static final int SPATIAL_SLOTS = 8;

    /// The number of temporal layers a layer key leaves room for: the 3-bit VP9 `TID` (VP8's has 2 bits).
    private static final int TEMPORAL_SLOTS = 8;

    /// The `TL0PICIDX` groups whose base layer frames are kept per spatial layer, a power of two: a frame references
    /// the base layer frame of its own group or the one before, so older groups only matter to frames that waited
    /// longer than any wait budget.
    private static final int BASE_GROUPS = 512;

    /// The frames kept per temporal and spatial layer, a power of two.
    private static final int LAYER_FRAMES = 64;

    /// The frame ids [#seen] remembers, a power of two: how far back a frame without the layer sync bit looks for a
    /// missing picture, far more than the two `TL0PICIDX` groups its references span.
    static final int SEEN_FRAMES = 1024;

    /// The most references the layering rule names: the lower spatial layer, the base layer frame, the latest frame
    /// of each layer between, and the previous frame of the same layer.
    private static final int MAX_LAYERED_REFERENCES = TEMPORAL_SLOTS + 2;

    /// The id that stands for no frame; never an id, which unwrapped counters keep far above it.
    static final long NONE = Long.MIN_VALUE;

    /// Whether frames are independent: the format does not [signal key frames][PayloadFormat#signalsKeyFrames()], as
    /// the passthrough format does not.
    private final boolean independent;

    /// Whether an unwrapped sequence number carried no media, so a frame numbered by sequence that follows it
    /// references the frame before it; asked each time references are resolved, since the number may be reported
    /// after the frame was assembled.
    private final LongPredicate empty;

    /// The highest unwrapped VP8 picture id, or `-1` before the first; it is congruent to the picture ids modulo 128
    /// whatever their width, since a sender may change the width mid-stream and continue its numbering.
    private long newestVp8PictureId = -1;

    /// The value subtracted from an unwrapped VP8 picture id to give the 15-bit id the sender sends for it, chosen
    /// when the sender moves to 15-bit ids; a multiple of 128.
    private long longVp8PictureIdBias;

    /// Whether the newest VP8 picture id had 15 bits rather than 7.
    private boolean longVp8PictureIds;

    /// The unwrapper of VP9 picture ids of the width of the latest, or `null` before the first.
    private Unwrapper vp9PictureIds;

    /// The width of the VP9 picture ids [#vp9PictureIds] unwraps, or `0` before the first.
    private int vp9PictureIdBits;

    /// What [#vp9PictureIds] values are shifted by, so the numbering continues across a change of width.
    private long vp9PictureOffset;

    /// The newest unwrapped VP9 picture id, or `-1` before the first.
    private long vp9NewestPicture = -1;

    /// What the ids from picture ids and descriptor frame numbers are shifted by.
    private long idOffset;

    /// The picture group of the latest VP9 scalability structure that described one, or `null`.
    private List<Vp9ScalabilityStructure.PictureGroupEntry> pictureGroup;

    /// The unwrapped picture id of the picture that carried [#pictureGroup], its first entry.
    private long pictureGroupStart;

    /// The unwrapper of `TL0PICIDX`.
    private Unwrapper tl0Indices = new Unwrapper(8);

    /// The base layer frames per spatial layer, or `null` for a layer not seen: the slot of a group is
    /// `2 * (group % BASE_GROUPS)`, holding the group it was written for (or [#NONE]) and the frame id.
    private final long[][] baseFrames = new long[SPATIAL_SLOTS][];

    /// The frames seen per temporal and spatial layer, by layer key (`tid * 8 + sid`), or `null` for a layer not seen.
    private final LayerFrames[] layerFrames = new LayerFrames[TEMPORAL_SLOTS * SPATIAL_SLOTS];

    /// The ids of the frames [#remember] recorded, each in the slot `id % SEEN_FRAMES`, or [#NONE] for an empty slot.
    private final long[] seen = filled(SEEN_FRAMES);

    /// The references the layering rule names for one frame, in order and without repeats; reused, since the finder
    /// is called under the assembler's lock.
    private final long[] scratch = new long[MAX_LAYERED_REFERENCES];

    /// Creates a finder for a format.
    ///
    /// @param empty whether an unwrapped sequence number carried no media
    ReferenceFinder(PayloadFormat format, LongPredicate empty) {
        this.independent = !format.signalsKeyFrames();
        this.empty = empty;
    }

    /// The identity and reference rule of one frame.
    ///
    /// @param id                 the frame id
    /// @param keyFrame           whether it is a key frame
    /// @param rule               how its references are found
    /// @param numberedBySequence whether the id is the frame's last unwrapped sequence number, which stays above the
    ///                           released frames when the sequence numbers restart, rather than a picture id or a
    ///                           descriptor frame number
    record Identity(long id, boolean keyFrame, Rule rule, boolean numberedBySequence) {
        /// Creates the identity of a frame numbered by its picture id or descriptor frame number.
        Identity(long id, boolean keyFrame, Rule rule) {
            this(id, keyFrame, rule, false);
        }
    }

    /// How the references of a frame are found.
    sealed interface Rule {
        /// References known at assembly.
        ///
        /// @param references the frame ids
        record Fixed(List<Long> references) implements Rule {
        }

        /// The frame ending at the last packet before a sequence number that carried media.
        ///
        /// @param sequence the unwrapped sequence number of the packet right before the frame
        /// @param direct   the frame ending at `sequence`, the reference while that number is not reported empty
        record Previous(long sequence, List<Long> direct) implements Rule {
        }

        /// The temporal layering rule, resolved against the frames seen.
        ///
        /// @param group      the unwrapped `TL0PICIDX`
        /// @param temporalId the temporal layer
        /// @param spatialId  the spatial layer
        /// @param layerSync  whether the frame references no earlier frame of its own temporal layer
        /// @param baseOnly   whether the frame references only the base layer frame of its group (and `lower`), as
        ///                   a VP8 frame with the `Y` bit does, not the frames of the layers between
        /// @param lower      the frame of the lower spatial layer the frame references, or [#NONE]
        /// @param step       the distance between the ids of consecutive pictures of the frame's spatial layer
        record Layered(long group, int temporalId, int spatialId, boolean layerSync, boolean baseOnly, long lower,
                       int step)
                implements Rule {
        }
    }

    /// {@return the identity of an assembled frame}
    ///
    /// @param frame         the frame
    /// @param firstSequence the unwrapped sequence number of its first packet
    /// @param lastSequence  the unwrapped sequence number of its last packet
    Identity identify(EncodedFrame frame, long firstSequence, long lastSequence) {
        var metadata = frame.metadata();
        var keyFrame = frame.keyFrame();
        if (metadata.frameId().isPresent()) {
            var id = metadata.frameId().getAsLong();
            var dependencies = metadata.dependencies();
            if (idOffset != 0) {
                id += idOffset;
                dependencies = dependencies.stream().map(this::shift).toList();
            }
            return new Identity(id, keyFrame, new Rule.Fixed(dependencies));
        }
        if (metadata instanceof Vp8FrameMetadata vp8 && vp8.pictureId().isPresent()) {
            var id = shift(unwrapVp8PictureId(vp8.pictureId().getAsInt(), vp8.pictureIdBits() != 7));
            if (keyFrame) {
                remember(vp8.tl0PicIndex().isPresent() ? tl0Indices.unwrap(vp8.tl0PicIndex().getAsInt()) : -1, 0, 0, id);
                return new Identity(id, true, new Rule.Fixed(List.of()));
            }
            if (vp8.tl0PicIndex().isEmpty() || vp8.temporalId().isEmpty()) {
                return new Identity(id, false, new Rule.Fixed(List.of(id - 1)));
            }
            var group = tl0Indices.unwrap(vp8.tl0PicIndex().getAsInt());
            var temporal = vp8.temporalId().getAsInt();
            remember(group, temporal, 0, id);
            var sync = vp8.layerSync();
            return new Identity(id, false, new Rule.Layered(group, temporal, 0, sync, sync, NONE, 1));
        }
        if (metadata instanceof Vp9FrameMetadata vp9 && vp9.pictureId().isPresent()) {
            var picture = unwrapVp9Picture(vp9.pictureId().getAsInt(), vp9.pictureIdBits());
            var spatial = vp9.spatialId().orElse(0);
            var id = shift(picture * SPATIAL_SLOTS + spatial);
            var lower = vp9.interLayerPredicted() && spatial > 0 ? id - 1 : NONE;
            var group = vp9.tl0PicIndex().isPresent() ? tl0Indices.unwrap(vp9.tl0PicIndex().getAsInt()) : -1;
            var temporal = vp9.temporalId().orElse(0);
            if (group >= 0) {
                remember(group, temporal, spatial, id);
            }
            var structure = vp9.scalabilityStructure();
            if (structure.isPresent() && !structure.get().pictureGroup().isEmpty()) {
                pictureGroup = structure.get().pictureGroup();
                pictureGroupStart = picture;
            }
            if (!vp9.interPicturePredicted()) {
                return new Identity(id, lower == NONE, new Rule.Fixed(lower == NONE ? List.of() : List.of(lower)));
            }
            if (vp9.flexibleMode()) {
                return new Identity(id, false, new Rule.Fixed(pictureReferences(lower, picture, spatial,
                        vp9.referenceDiffs())));
            }
            var entry = pictureGroupEntry(picture, temporal);
            if (entry.isPresent() && !entry.get().referenceDiffs().isEmpty()) {
                return new Identity(id, false, new Rule.Fixed(pictureReferences(lower, picture, spatial,
                        entry.get().referenceDiffs())));
            }
            if (group < 0) {
                var previous = shift((picture - 1) * SPATIAL_SLOTS + spatial);
                return new Identity(id, false, new Rule.Fixed(lower == NONE ? List.of(previous)
                        : List.of(lower, previous)));
            }
            return new Identity(id, false, new Rule.Layered(group, temporal, spatial, vp9.switchingUpPoint(), false,
                    lower, SPATIAL_SLOTS));
        }
        if (independent) {
            return new Identity(lastSequence, keyFrame, new Rule.Fixed(List.of()), true);
        }
        return new Identity(lastSequence, keyFrame, keyFrame ? new Rule.Fixed(List.of())
                : new Rule.Previous(firstSequence - 1, List.of(firstSequence - 1)), true);
    }

    /// {@return the identity of a key frame whose id fell to or below `floorId`, the newest frame released: the
    /// sender restarted its picture ids or frame numbers lower}
    ///
    /// Forgets the layer state of the old numbering, restarts the unwrappers at the frame, and shifts every later id
    /// so the frame's is `floorId + 1`.
    ///
    /// @param frame         the key frame
    /// @param firstSequence the unwrapped sequence number of its first packet
    /// @param lastSequence  the unwrapped sequence number of its last packet
    /// @param floorId       the id the frame's must exceed
    Identity rebase(EncodedFrame frame, long firstSequence, long lastSequence, long floorId) {
        forget();
        idOffset = 0;
        var raw = identify(frame, firstSequence, lastSequence);
        forget();
        idOffset = floorId + 1 - raw.id();
        return identify(frame, firstSequence, lastSequence);
    }

    /// {@return the unwrapped value of a VP8 picture id}
    ///
    /// RFC 7741 lets the sender change the width of its picture ids mid-stream, so ids of either width share one
    /// numbering: a 7-bit id is taken next to the newest id by its low 7 bits, and the first 15-bit id after 7-bit
    /// ones the same way, fixing which 15-bit id stands for which unwrapped one. The first id unwraps to itself plus
    /// `2^15` whatever its width, so no later id, which is at most `2^14` below the newest, is negative.
    ///
    /// @param input     the picture id
    /// @param longField whether the id has 15 bits rather than 7
    private long unwrapVp8PictureId(int input, boolean longField) {
        long unwrapped;
        if (newestVp8PictureId < 0) {
            unwrapped = 0x8000L + input;
            longVp8PictureIdBias = 0;
        } else if (longField && longVp8PictureIds) {
            unwrapped = newestVp8PictureId
                    + nearestDelta(input - (newestVp8PictureId - longVp8PictureIdBias), 0x8000L);
        } else {
            unwrapped = newestVp8PictureId + nearestDelta(input - newestVp8PictureId, 0x80L);
            if (longField) {
                longVp8PictureIdBias = unwrapped - input;
            }
        }
        longVp8PictureIds = longField;
        newestVp8PictureId = Math.max(newestVp8PictureId, unwrapped);
        return unwrapped;
    }

    /// {@return the difference `difference` modulo `modulus`, taken in `(-modulus / 2, modulus / 2]`}
    private static long nearestDelta(long difference, long modulus) {
        var delta = Math.floorMod(difference, modulus);
        return delta > modulus / 2 ? delta - modulus : delta;
    }

    /// Forgets the picture groups, layer frames and unwrapped counters seen.
    private void forget() {
        newestVp8PictureId = -1;
        vp9PictureIds = null;
        vp9PictureIdBits = 0;
        vp9PictureOffset = 0;
        vp9NewestPicture = -1;
        tl0Indices = new Unwrapper(8);
        pictureGroup = null;
        for (var slots : baseFrames) {
            if (slots != null) {
                Arrays.fill(slots, NONE);
            }
        }
        for (var frames : layerFrames) {
            if (frames != null) {
                frames.clear();
            }
        }
        Arrays.fill(seen, NONE);
    }

    /// {@return the unwrapped value of a VP9 picture id, modulo `2^bits`}
    ///
    /// The width may change within a stream (the `M` bit is per packet), and the low 7 bits of an id continue across
    /// the change, so the first id of a new width is placed nearest the newest picture by its low 7 bits and later
    /// ids of that width follow it. The first id unwraps to itself plus `2^15` whatever its width, so no later id,
    /// which is at most `2^14` below the newest, is negative.
    ///
    /// @param pictureId the picture id
    /// @param bits      its width, `7` or `15`
    private long unwrapVp9Picture(int pictureId, int bits) {
        long picture;
        if (bits == vp9PictureIdBits) {
            picture = vp9PictureIds.unwrap(pictureId) + vp9PictureOffset;
        } else {
            vp9PictureIds = new Unwrapper(bits);
            vp9PictureIdBits = bits;
            var first = vp9PictureIds.unwrap(pictureId);
            if (vp9NewestPicture < 0) {
                picture = 0x8000L + pictureId;
            } else {
                var delta = Math.floorMod(pictureId - vp9NewestPicture, 128);
                picture = vp9NewestPicture + (delta > 64 ? delta - 128 : delta);
            }
            vp9PictureOffset = picture - first;
        }
        if (picture > vp9NewestPicture) {
            vp9NewestPicture = picture;
        }
        return picture;
    }

    /// {@return the references of a VP9 picture named by picture id differences: the lower spatial layer, if any,
    /// then the same spatial layer of each picture `diffs` points back to}
    private List<Long> pictureReferences(long lower, long picture, int spatial, List<Integer> diffs) {
        var result = new ArrayList<Long>(diffs.size() + 1);
        if (lower != NONE) {
            result.add(lower);
        }
        for (var index = 0; index < diffs.size(); index++) {
            result.add(shift((picture - diffs.get(index)) * SPATIAL_SLOTS + spatial));
        }
        return result;
    }

    /// {@return an id from a picture id or a descriptor frame number, shifted by the offset of the last rebase}
    private long shift(long id) {
        return id + idOffset;
    }

    /// {@return the entry of the latest picture group that a non-flexible picture follows: the pictures after the
    /// one that carried the structure cycle through its entries; an empty optional without a group, or when the
    /// entry's temporal layer is not the picture's, which means the stream left the group}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9628.html#section-4.2.1 RFC 9628 section 4.2.1: Scalability Structure (SS)
    private Optional<Vp9ScalabilityStructure.PictureGroupEntry> pictureGroupEntry(long picture, int temporal) {
        if (pictureGroup == null || picture < pictureGroupStart) {
            return Optional.empty();
        }
        var entry = pictureGroup.get((int) ((picture - pictureGroupStart) % pictureGroup.size()));
        return entry.temporalId() == temporal ? Optional.of(entry) : Optional.empty();
    }

    /// {@return the references of a frame, or an empty optional while some cannot be named}
    Optional<List<Long>> references(Identity identity) {
        if (identity.keyFrame()) {
            return Optional.of(List.of());
        }
        return switch (identity.rule()) {
            case Rule.Fixed(var references) -> Optional.of(references);
            case Rule.Previous(var sequence, var direct) -> {
                var previous = previousWithMedia(sequence);
                yield Optional.of(previous == sequence ? direct : List.of(previous));
            }
            case Rule.Layered layered -> {
                var count = layeredReferences(identity.id(), layered);
                yield count < 0 ? Optional.empty() : Optional.of(boxed(count));
            }
        };
    }

    /// {@return whether every reference of a frame can be named and is in `released`}
    ///
    /// The references are those of [#references(Identity)], tested in place, since the assembler asks again for
    /// every pending frame each time one completes.
    ///
    /// @param released the frame ids released
    boolean resolved(Identity identity, BoundedLongSet released) {
        if (identity.keyFrame()) {
            return true;
        }
        return switch (identity.rule()) {
            case Rule.Fixed(var references) -> {
                for (var index = 0; index < references.size(); index++) {
                    if (!released.contains(references.get(index))) {
                        yield false;
                    }
                }
                yield true;
            }
            case Rule.Previous(var sequence, var direct) -> {
                var previous = previousWithMedia(sequence);
                yield released.contains(previous == sequence ? direct.getFirst() : previous);
            }
            case Rule.Layered layered -> {
                var count = layeredReferences(identity.id(), layered);
                if (count < 0) {
                    yield false;
                }
                for (var index = 0; index < count; index++) {
                    if (!released.contains(scratch[index])) {
                        yield false;
                    }
                }
                yield true;
            }
        };
    }

    /// {@return whether every reference of a frame can be named and is in `released` or `pending`: a frame that
    /// still waits only for references held for release, which an older frame holds back, may become decodable}
    ///
    /// @param released the frame ids released
    /// @param pending  the frames held for release, by id
    boolean awaitable(Identity identity, BoundedLongSet released, SortedLongMap<?> pending) {
        if (identity.keyFrame()) {
            return true;
        }
        return switch (identity.rule()) {
            case Rule.Fixed(var references) -> {
                for (var index = 0; index < references.size(); index++) {
                    if (!held(references.get(index), released, pending)) {
                        yield false;
                    }
                }
                yield true;
            }
            case Rule.Previous(var sequence, var direct) -> {
                var previous = previousWithMedia(sequence);
                yield held(previous == sequence ? direct.getFirst() : previous, released, pending);
            }
            case Rule.Layered layered -> {
                var count = layeredReferences(identity.id(), layered);
                if (count < 0) {
                    yield false;
                }
                for (var index = 0; index < count; index++) {
                    if (!held(scratch[index], released, pending)) {
                        yield false;
                    }
                }
                yield true;
            }
        };
    }

    /// {@return whether a frame id was released or is held for release}
    private static boolean held(long id, BoundedLongSet released, SortedLongMap<?> pending) {
        return released.contains(id) || pending.containsKey(id);
    }

    /// {@return the last unwrapped sequence number at or before `sequence` that was not reported empty}
    private long previousWithMedia(long sequence) {
        var previous = sequence;
        while (empty.test(previous)) {
            previous--;
        }
        return previous;
    }

    /// Writes the references the layering rule names for a frame into [#scratch], in order; above the base layer,
    /// without repeats and without ids at or above the frame's.
    ///
    /// A frame without the layer sync bit may reference any frame of a layer at or below its own since its earliest
    /// reference, and a picture of that span never seen may be one, so it is not resolved until every picture of
    /// its spatial layer between its earliest reference and itself was seen. When no frame of its layer was seen since
    /// the previous group began, one of that group may have been lost, so the span starts at the base layer frame of
    /// the previous group instead.
    ///
    /// @param id the frame id
    /// @return how many it wrote, or `-1` while the base layer frame it needs, or a picture its references may
    ///         include, was not seen
    private int layeredReferences(long id, Rule.Layered rule) {
        var group = rule.group();
        var temporal = rule.temporalId();
        var spatial = rule.spatialId();
        var count = append(0, rule.lower(), id);
        var base = baseFrame(temporal == 0 ? group - 1 : group, spatial);
        if (base == NONE) {
            return -1;
        }
        if (temporal == 0) {
            // The base layer frame of the previous group is a reference even when not below the frame's id, which
            // then waits for it until it times out
            scratch[count] = base;
            return count + 1;
        }
        count = append(count, base, id);
        if (rule.baseOnly()) {
            return count;
        }
        for (var layer = 1; layer < temporal; layer++) {
            count = append(count, latest(layer, spatial, id, group, group), id);
        }
        if (!rule.layerSync()) {
            var previous = latest(temporal, spatial, id, group - 1, group);
            count = append(count, previous, id);
            var earliest = base;
            if (previous == NONE) {
                // No frame of the layer was seen since the previous group began, so one of that group may have
                // been lost: the scan starts at its base layer frame, when that was seen
                var previousBase = baseFrame(group - 1, spatial);
                if (previousBase != NONE) {
                    earliest = Math.min(earliest, previousBase);
                }
            }
            for (var index = 0; index < count; index++) {
                if (scratch[index] != rule.lower()) {
                    earliest = Math.min(earliest, scratch[index]);
                }
            }
            var step = rule.step();
            var from = Math.max(earliest, id - (long) step * SEEN_FRAMES) + step;
            for (var picture = from; picture < id; picture += step) {
                if (seen[(int) (picture & (SEEN_FRAMES - 1))] != picture) {
                    return -1;
                }
            }
        }
        return count;
    }

    /// {@return the count of [#scratch] after adding `reference`, unless it is [#NONE], not below `id`, or held}
    private int append(int count, long reference, long id) {
        if (reference == NONE || reference >= id) {
            return count;
        }
        for (var index = 0; index < count; index++) {
            if (scratch[index] == reference) {
                return count;
            }
        }
        scratch[count] = reference;
        return count + 1;
    }

    /// {@return the first `count` ids of [#scratch] as a list}
    private List<Long> boxed(int count) {
        return switch (count) {
            case 0 -> List.of();
            case 1 -> List.of(scratch[0]);
            case 2 -> List.of(scratch[0], scratch[1]);
            case 3 -> List.of(scratch[0], scratch[1], scratch[2]);
            default -> {
                var result = new Long[count];
                for (var index = 0; index < count; index++) {
                    result[index] = scratch[index];
                }
                yield List.of(result);
            }
        };
    }

    /// Records a frame seen in a layer.
    private void remember(long group, int temporal, int spatial, long id) {
        var at = (int) (id & (SEEN_FRAMES - 1));
        seen[at] = Math.max(seen[at], id);
        if (group >= 0 && temporal == 0) {
            var slots = baseFrames[spatial];
            if (slots == null) {
                slots = new long[2 * BASE_GROUPS];
                Arrays.fill(slots, NONE);
                baseFrames[spatial] = slots;
            }
            var slot = 2 * (int) (group & (BASE_GROUPS - 1));
            if (slots[slot] < group) {
                slots[slot] = group;
                slots[slot + 1] = id;
            } else if (slots[slot] == group) {
                slots[slot + 1] = Math.max(slots[slot + 1], id);
            }
        }
        var key = temporal * SPATIAL_SLOTS + spatial;
        var frames = layerFrames[key];
        if (frames == null) {
            frames = new LayerFrames();
            layerFrames[key] = frames;
        }
        frames.put(id, group);
    }

    /// {@return a new array of `length` [#NONE]s}
    private static long[] filled(int length) {
        var result = new long[length];
        Arrays.fill(result, NONE);
        return result;
    }

    /// {@return the base layer frame of a group and spatial layer, or [#NONE] when it was not seen or a group
    /// [#BASE_GROUPS] later took its slot}
    private long baseFrame(long group, int spatial) {
        var slots = baseFrames[spatial];
        if (slots == null || group < 0) {
            return NONE;
        }
        var slot = 2 * (int) (group & (BASE_GROUPS - 1));
        return slots[slot] == group ? slots[slot + 1] : NONE;
    }

    /// {@return the latest frame of a layer before `id` whose group is in `minGroup..maxGroup`, or [#NONE]}
    private long latest(int temporal, int spatial, long id, long minGroup, long maxGroup) {
        var frames = layerFrames[temporal * SPATIAL_SLOTS + spatial];
        return frames == null ? NONE : frames.latest(id, minGroup, maxGroup);
    }

    /// The latest [#LAYER_FRAMES] frames of one layer, sorted by frame id in a ring of two parallel arrays, each with
    /// its `TL0PICIDX` group; frames arrive mostly in increasing id, so adding one usually moves nothing.
    private static final class LayerFrames {
        /// The frame ids, sorted from position 0 at [#head].
        private final long[] ids = new long[LAYER_FRAMES];

        /// The group of each frame of [#ids].
        private final long[] groups = new long[LAYER_FRAMES];

        /// The array index of the smallest id.
        private int head;

        /// The number of frames held.
        private int size;

        /// Adds a frame, or replaces the group of one held; when full, the smallest id leaves, so a frame older than
        /// every one held is not kept.
        void put(long id, long group) {
            if (size == 0 || id > ids[index(size - 1)]) {
                if (size == LAYER_FRAMES) {
                    head = (head + 1) & (LAYER_FRAMES - 1);
                    size--;
                }
                var at = index(size);
                ids[at] = id;
                groups[at] = group;
                size++;
                return;
            }
            var position = below(id);
            if (ids[index(position)] == id) {
                groups[index(position)] = group;
                return;
            }
            if (size == LAYER_FRAMES) {
                if (position == 0) {
                    return;
                }
                head = (head + 1) & (LAYER_FRAMES - 1);
                size--;
                position--;
            }
            for (var from = size; from > position; from--) {
                ids[index(from)] = ids[index(from - 1)];
                groups[index(from)] = groups[index(from - 1)];
            }
            ids[index(position)] = id;
            groups[index(position)] = group;
            size++;
        }

        /// {@return the latest frame before `id` whose group is in `minGroup..maxGroup`, looking back until a group
        /// below `minGroup`, or [#NONE]}
        long latest(long id, long minGroup, long maxGroup) {
            for (var position = below(id) - 1; position >= 0; position--) {
                var group = groups[index(position)];
                if (group >= minGroup && group <= maxGroup) {
                    return ids[index(position)];
                }
                if (group < minGroup) {
                    break;
                }
            }
            return NONE;
        }

        /// Forgets every frame.
        void clear() {
            head = 0;
            size = 0;
        }

        /// {@return the number of frames whose id is below `id`, the position `id` would take}
        private int below(long id) {
            var low = 0;
            var high = size;
            while (low < high) {
                var middle = (low + high) >>> 1;
                if (ids[index(middle)] < id) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            return low;
        }

        /// {@return the array index of a position from the smallest id}
        private int index(int position) {
            return (head + position) & (LAYER_FRAMES - 1);
        }
    }
}
