package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Resolution;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/// The parameter sets an H.264 or H.265 stream has declared, by type and id, and the ones a random access picture
/// needs to decode on its own.
///
/// A stream may declare several sets of a type, in band or in `sprop-parameter-sets`, each slice naming its picture
/// parameter set by id and each picture parameter set its sequence parameter set (and, in H.265, each sequence
/// parameter set its video parameter set). A set replaces only the remembered one of its type and id. A random access
/// picture is resolved through that chain from the slices to the top: the sets its access unit carries count first,
/// then the remembered ones, which are the ones to insert before it.
///
/// Memory stays bounded: a set longer than [#MAX_SET_BYTES] is not remembered (and forgets the one of its id), and once
/// the remembered sets pass [#MAX_TOTAL_BYTES] the ones stored longest ago are forgotten, those of the type that grew
/// first; a set seen again counts as stored again. A picture that names a forgotten set is resolved as incomplete,
/// never with a wrong set.
///
/// Not safe for concurrent use.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-8.1 RFC 6184 section 8.1: Media Type Registration
/// @spec https://www.rfc-editor.org/rfc/rfc7798.html#section-7.1 RFC 7798 section 7.1: Media Type Registration
final class NalParameterSets {
    /// The longest parameter set, header included, that is remembered, in bytes.
    ///
    /// Real VPS, SPS and PPS units are tens to a few hundred bytes; the cap leaves ample margin while keeping a peer
    /// from pinning a multi-megabyte set that every later one-packet random access picture would copy into its frame.
    static final int MAX_SET_BYTES = 4096;

    /// The most bytes the remembered sets may hold together: sixteen sets of the longest size, far more than the
    /// handful of sets an encoder declares, while H.264 alone allows 288 ids.
    static final int MAX_TOTAL_BYTES = 16 * MAX_SET_BYTES;

    /// The bytes of a NAL unit read to find its ids: an H.265 sequence parameter set with seven sub-layers holds
    /// its id within its first hundred bytes, every other unit within its first few.
    private static final int ID_BYTES = 128;

    /// The syntax of the stream.
    private final NalSyntax syntax;

    /// The remembered sets, by [#key(int,int)], the one stored longest ago first.
    private final Map<Integer, ParameterSet> sets = new LinkedHashMap<>();

    /// The bytes the remembered sets hold.
    private int totalBytes;

    /// The resolution of the last sequence parameter set remembered whose size parses.
    private Optional<Resolution> lastResolution = Optional.empty();

    /// Creates an empty set of parameter sets.
    NalParameterSets(NalSyntax syntax) {
        this.syntax = syntax;
    }

    /// A parameter set with its ids.
    ///
    /// @param index      the index of its type in the syntax's parameter set order
    /// @param id         its id
    /// @param reference  the id of the set of the preceding type it names, or [NalSyntax#NO_REFERENCE]
    /// @param nal        the NAL unit, header included
    /// @param resolution the picture size of a sequence parameter set, empty for other types or when it does not
    ///                   parse
    record ParameterSet(int index, int id, int reference, ByteBuffer nal, Optional<Resolution> resolution) {
    }

    /// The parameter sets one access unit carries: the last of each type and id, since a set replaces the earlier one
    /// of its type and id in decoding order.
    ///
    /// It holds at most one set per type and id, a few hundred at most, so an access unit that repeats sets does not
    /// make resolving its slices slower.
    static final class AccessUnitSets {
        /// The sets, one per type and id, in the order they were first added.
        private final List<ParameterSet> sets = new ArrayList<>(3);

        /// Adds a set as [NalParameterSets#remember] returned it, replacing the one of its type and id.
        void add(ParameterSet set) {
            for (var index = 0; index < sets.size(); index++) {
                var carried = sets.get(index);
                if (carried.index() == set.index() && carried.id() == set.id()) {
                    sets.set(index, set);
                    return;
                }
            }
            sets.add(set);
        }

        /// {@return the set of a type index and id, or `null` when the access unit carries none}
        private ParameterSet find(int index, int id) {
            for (var i = 0; i < sets.size(); i++) {
                var set = sets.get(i);
                if (set.index() == index && set.id() == id) {
                    return set;
                }
            }
            return null;
        }
    }

    /// What a random access picture needs beyond its own access unit.
    ///
    /// @param missing    the remembered sets to insert before the picture, in the order sets precede a picture
    /// @param complete   whether every slice resolved to a full chain of sets, so the picture decodes on its own
    ///                   with `missing` inserted
    /// @param resolution the picture size of the sequence parameter set the slices name, empty when none resolved
    record Needs(List<ByteBuffer> missing, boolean complete, Optional<Resolution> resolution) {
    }

    /// {@return whether a NAL unit type is a parameter set}
    boolean isParameterSet(int type) {
        return syntax.parameterSetIndex(type) >= 0;
    }

    /// {@return the index of a parameter set type in the syntax's parameter set order, where a set names one of the
    /// preceding type, or `-1` when the type is not a parameter set}
    int order(int type) {
        return syntax.parameterSetIndex(type);
    }

    /// {@return the resolution of the last sequence parameter set remembered whose size parses}
    Optional<Resolution> lastResolution() {
        return lastResolution;
    }

    /// Remembers a parameter set, replacing the one of its type and id unless that holds the same bytes.
    ///
    /// @param nal  the NAL unit, header included, whole; it is copied when stored
    /// @param type its type, a parameter set type of the syntax
    /// @return the set with its ids, stored or not, or `null` when its ids do not parse
    ParameterSet remember(ByteBuffer nal, int type) {
        var index = syntax.parameterSetIndex(type);
        var ids = ids(nal, type);
        if (ids == null) {
            return null;
        }
        var key = key(index, ids.id());
        var stored = sets.get(key);
        if (nal.remaining() > MAX_SET_BYTES) {
            if (stored != null) {
                forget(key);
            }
            return new ParameterSet(index, ids.id(), ids.reference(), nal, Optional.empty());
        }
        if (stored != null && stored.nal().equals(nal)) {
            // Seen again: kept as the most recent, so a set the stream keeps sending outlives stale ones
            sets.remove(key);
            sets.put(key, stored);
            return stored;
        }
        if (stored != null) {
            forget(key);
        }
        var copy = NalUnits.copy(nal);
        var resolution = type == syntax.spsType() ? syntax.resolution(copy) : Optional.<Resolution>empty();
        var set = new ParameterSet(index, ids.id(), ids.reference(), copy, resolution);
        sets.put(key, set);
        totalBytes += copy.remaining();
        if (resolution.isPresent()) {
            lastResolution = resolution;
        }
        evict(set);
        return set;
    }

    /// Resolves the parameter sets a random access picture needs.
    ///
    /// Each picture parameter set id the slices name is resolved once, so the cost is linear in the slices however
    /// many share an id.
    ///
    /// @param present the sets the picture's access unit carries
    /// @param slices  the random access slices of the picture, each holding at least its NAL unit header and the
    ///                start of its slice header
    /// @return the remembered sets to insert and whether the picture is complete with them
    Needs resolve(AccessUnitSets present, List<ByteBuffer> slices) {
        var missing = new ArrayList<ParameterSet>();
        // The ids already resolved: the last one, and a set of every one once the slices name a second
        var previous = -1L;
        BitSet resolved = null;
        var complete = !slices.isEmpty();
        var resolution = Optional.<Resolution>empty();
        var last = syntax.parameterSetTypeCount() - 1;
        var spsIndex = syntax.parameterSetIndex(syntax.spsType());
        for (var slice : slices) {
            var parsed = slicePictureParameterSetId(slice);
            if (parsed < 0) {
                complete = false;
                continue;
            }
            if (parsed == previous) {
                continue;
            }
            if (previous >= 0) {
                if (resolved == null) {
                    resolved = new BitSet();
                    resolved.set((int) previous);
                }
                if (resolved.get((int) parsed)) {
                    continue;
                }
                resolved.set((int) parsed);
            }
            previous = parsed;
            var id = (int) parsed;
            for (var index = last; index >= 0; index--) {
                var set = present.find(index, id);
                if (set == null) {
                    set = sets.get(key(index, id));
                    if (set == null) {
                        complete = false;
                        break;
                    }
                    if (!missing.contains(set)) {
                        missing.add(set);
                    }
                }
                if (index == spsIndex && resolution.isEmpty()) {
                    resolution = set.resolution();
                }
                if (index == 0) {
                    break;
                }
                if (set.reference() == NalSyntax.NO_REFERENCE) {
                    complete = false;
                    break;
                }
                id = set.reference();
            }
        }
        missing.sort((first, second) -> Integer.compare(first.index(), second.index()));
        var nals = new ArrayList<ByteBuffer>(missing.size());
        for (var set : missing) {
            nals.add(set.nal().duplicate());
        }
        return new Needs(nals, complete, resolution);
    }

    /// Forgets the sets stored longest ago until the remembered ones fit in [#MAX_TOTAL_BYTES], those of the type
    /// just stored first: that type is what grew, and the sets of the other types are what its sets name.
    ///
    /// @param kept the set just stored, which stays
    private void evict(ParameterSet kept) {
        for (var sameType = true; totalBytes > MAX_TOTAL_BYTES; sameType = false) {
            var iterator = sets.values().iterator();
            while (totalBytes > MAX_TOTAL_BYTES && iterator.hasNext()) {
                var set = iterator.next();
                if (set != kept && (!sameType || set.index() == kept.index())) {
                    totalBytes -= set.nal().remaining();
                    iterator.remove();
                }
            }
            if (!sameType) {
                return;
            }
        }
    }

    /// Forgets a remembered set.
    private void forget(int key) {
        var removed = sets.remove(key);
        if (removed != null) {
            totalBytes -= removed.nal().remaining();
        }
    }

    /// {@return the ids of a parameter set, or `null` when they do not parse}
    private NalSyntax.SetIds ids(ByteBuffer nal, int type) {
        try {
            var rbsp = NalUnits.unescape(nal, ID_BYTES);
            var headerSize = syntax.headerSize();
            return syntax.ids(type, new BitReader(rbsp, headerSize, rbsp.length - headerSize));
        } catch (IndexOutOfBoundsException exception) {
            return null;
        }
    }

    /// {@return the picture parameter set id a slice names, or `-1` when it does not parse}
    private long slicePictureParameterSetId(ByteBuffer slice) {
        try {
            var headerSize = syntax.headerSize();
            var rbsp = NalUnits.unescape(slice, 32);
            var header = headerSize == 1 ? rbsp[0] & 0xFF : (rbsp[0] & 0xFF) << 8 | rbsp[1] & 0xFF;
            return syntax.slicePictureParameterSetId(syntax.type(header),
                    new BitReader(rbsp, headerSize, rbsp.length - headerSize));
        } catch (IndexOutOfBoundsException exception) {
            return -1;
        }
    }

    /// {@return the key of a set: its type index and id}
    private static int key(int index, int id) {
        return index << 16 | id;
    }
}
