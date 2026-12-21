package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

/// The depacketizer of the NAL-unit formats, H.264 and H.265: it rebuilds an Annex B access unit from single NAL
/// unit, aggregation and fragmentation packets.
///
/// It remembers the parameter sets of the stream by type and id, seeded from the format parameters, and inserts before
/// a random access picture the ones its slices name that its access unit lacks, so the frame it reports as a key
/// frame decodes on its own. A random access picture naming a parameter set never seen (or too long to remember) is
/// not reported as a key frame. When the units carry decoding order numbers
/// (H.265 with `sprop-max-don-diff` above zero), the NAL units of an access unit are put back in decoding order.
abstract sealed class NalDepacketizer implements FrameDepacketizer permits H264Depacketizer, H265Depacketizer {
    /// The parameter sets of the stream. A set longer than [NalParameterSets#MAX_SET_BYTES] still passes through in
    /// the access unit that carries it, but is not remembered, so a later random access picture naming it without
    /// carrying it is not reported as a key frame.
    private final NalParameterSets parameterSets;

    /// The codec of the format, which every frame names.
    private final Optional<Codec> codec;

    /// Creates a depacketizer.
    ///
    /// @param codec       the codec of the format
    /// @param syntax      the syntax of the codec
    /// @param initialSets the parameter sets the format parameters declare
    NalDepacketizer(Codec codec, NalSyntax syntax, List<ByteBuffer> initialSets) {
        this.codec = Optional.of(codec);
        this.parameterSets = new NalParameterSets(syntax);
        for (var set : initialSets) {
            if (set.remaining() >= headerSize() && parameterSets.isParameterSet(type(set))) {
                parameterSets.remember(set, type(set));
            }
        }
    }

    /// One unit of a payload: a whole NAL unit or a fragment of one.
    sealed interface Unit {
        /// A whole NAL unit.
        ///
        /// @param nal the NAL unit, header included
        /// @param don its decoding order number, when the stream carries them
        record Whole(ByteBuffer nal, OptionalInt don) implements Unit {
            /// Creates a unit without a decoding order number.
            Whole(ByteBuffer nal) {
                this(nal, OptionalInt.empty());
            }
        }

        /// A fragment of a NAL unit.
        ///
        /// @param header       the reconstructed NAL unit header, big-endian in the low `headerLength` bytes
        /// @param headerLength the length of the NAL unit header in bytes, `1` for H.264 and `2` for H.265
        /// @param start        whether the fragment starts the NAL unit
        /// @param end          whether the fragment ends it
        /// @param data         the fragment's bytes after the header
        /// @param don          the decoding order number of the NAL unit, which its first fragment carries when the
        ///                     stream has them
        record Fragment(int header, int headerLength, boolean start, boolean end, ByteBuffer data, OptionalInt don)
                implements Unit {
            /// Creates a fragment without a decoding order number.
            Fragment(int header, int headerLength, boolean start, boolean end, ByteBuffer data) {
                this(header, headerLength, start, end, data, OptionalInt.empty());
            }

            /// {@return a new array holding the reconstructed NAL unit header}
            byte[] headerBytes() {
                var bytes = new byte[headerLength];
                for (var index = 0; index < headerLength; index++) {
                    bytes[index] = (byte) (header >>> 8 * (headerLength - 1 - index));
                }
                return bytes;
            }
        }
    }

    /// The bytes of a random access slice read to find the picture parameter set it names, which its slice header
    /// gives within its first few bytes.
    private static final int SLICE_HEADER_BYTES = 32;

    /// The decoding order number [UnitVisitor] receives for a unit of a stream that carries none.
    static final int NO_DON = -1;

    /// Receives the units of a payload as [#walk(ByteBuffer,UnitVisitor)] finds them: as offsets into the payload,
    /// so a walk that only reads headers allocates nothing. A decoding order number is [#NO_DON] when the stream
    /// carries none. A walk that fails may have passed some units of the payload before it threw.
    interface UnitVisitor {
        /// Takes a whole NAL unit, header included: the `length` bytes of `payload` at `offset`.
        void whole(ByteBuffer payload, int offset, int length, int don);

        /// Takes a whole NAL unit whose header is apart from the rest in the payload, as a decoding order number
        /// separates them: `header`, then the `length` bytes of `payload` at `offset`.
        void detached(int header, ByteBuffer payload, int offset, int length, int don);

        /// Takes a fragment of a NAL unit, as [Unit.Fragment] describes it: its data is the `length` bytes of
        /// `payload` at `offset`.
        void fragment(int header, boolean start, boolean end, ByteBuffer payload, int offset, int length, int don);
    }

    /// Passes the units of a payload, in order, to a visitor.
    ///
    /// @throws PayloadFormatException if the payload is malformed or uses a packet type the format forbids
    abstract void walk(ByteBuffer payload, UnitVisitor visitor) throws PayloadFormatException;

    /// {@return the units of a payload, views of it}
    ///
    /// @throws PayloadFormatException if the payload is malformed or uses a packet type the format forbids
    final List<Unit> units(ByteBuffer payload) throws PayloadFormatException {
        var collector = new UnitCollector(headerSize());
        walk(payload, collector);
        return collector.units;
    }

    /// {@return the units of a parsed packet, views of its payload, from the structure
    /// [#parse(RtpPacket,DependencyDescriptor)] recorded}
    ///
    /// @throws PayloadFormatException if the packet was parsed by a depacketizer of another format
    final List<Unit> units(ParsedPacket packet) throws PayloadFormatException {
        var units = unitsOf(packet);
        var collector = new UnitCollector(headerSize());
        units.replay(packet.packet().payload(), collector);
        return collector.units;
    }

    /// {@return the unit structure a packet's parse recorded}
    ///
    /// @throws PayloadFormatException if the packet was parsed by a depacketizer of another format, the other NAL
    ///                                format included: its NAL unit headers have another size
    final Units unitsOf(ParsedPacket packet) throws PayloadFormatException {
        var units = Payloads.header(packet, Units.class);
        if (units.headerSize() != headerSize()) {
            throw new PayloadFormatException("packet parsed by a depacketizer of another format");
        }
        return units;
    }

    /// The NAL unit structure of one payload, as [#parse(RtpPacket,DependencyDescriptor)] reads it: every offset is
    /// relative to the start of the payload, and a decoding order number is [#NO_DON] when the stream carries none.
    ///
    /// Each NAL unit of a single NAL unit packet or a fragmentation unit is located once, as the packet arrives, so
    /// assembly and de-interleaving read no payload header again; those of an aggregation packet are found again.
    /// Their [#headerSize()] tells the units of H.264 from those of H.265.
    sealed interface Units extends PayloadHeader {
        /// {@return the NAL unit header size of the format that parsed the payload: 1 for H.264, 2 for H.265}
        int headerSize();

        /// Passes the units, in order, to a visitor, as [NalDepacketizer#walk(ByteBuffer,UnitVisitor)] passed them.
        ///
        /// @param payload the payload the units were read from, from position to limit
        void replay(ByteBuffer payload, UnitVisitor visitor);

        /// A payload holding one whole NAL unit: a single NAL unit packet, or an aggregation packet of one unit.
        ///
        /// @param headerSize the NAL unit header size of the format
        /// @param header     the NAL unit header, big-endian in the low `headerSize` bytes
        /// @param inPlace    whether the header is in the payload right before the rest of the unit; when `false`, a
        ///                   decoding order number or a PACI header separates them, and the NAL unit is `header`
        ///                   followed by the `length` bytes at `offset`
        /// @param offset     the offset of the NAL unit, or of the bytes after its header when it is not in place
        /// @param length     the bytes at `offset` that belong to the NAL unit
        /// @param don        the decoding order number
        record Whole(int headerSize, int header, boolean inPlace, int offset, int length, int don) implements Units {
            @Override
            public void replay(ByteBuffer payload, UnitVisitor visitor) {
                var base = payload.position();
                if (inPlace) {
                    visitor.whole(payload, base + offset, length, don);
                } else {
                    visitor.detached(header, payload, base + offset, length, don);
                }
            }
        }

        /// A payload holding a fragment of a NAL unit.
        ///
        /// @param headerSize the NAL unit header size of the format
        /// @param header     the reconstructed NAL unit header, big-endian in the low `headerSize` bytes
        /// @param start      whether the fragment starts the NAL unit
        /// @param end        whether the fragment ends it
        /// @param offset     the offset of the fragment's data
        /// @param length     the length of the fragment's data
        /// @param don        the decoding order number, which only the first fragment carries
        record Fragment(int headerSize, int header, boolean start, boolean end, int offset, int length, int don)
                implements Units {
            @Override
            public void replay(ByteBuffer payload, UnitVisitor visitor) {
                visitor.fragment(header, start, end, payload, payload.position() + offset, length, don);
            }
        }

        /// A payload holding several whole NAL units, each with its header in place.
        ///
        /// The units are found again by walking the payload when they are replayed, so a held packet keeps nothing
        /// per unit: a packet of many tiny units would otherwise hold several times its own size.
        ///
        /// @param parser   the depacketizer that parsed the payload, which walks it again
        /// @param numbered whether every NAL unit carries a decoding order number
        record Aggregate(NalDepacketizer parser, boolean numbered) implements Units {
            @Override
            public int headerSize() {
                return parser.headerSize();
            }

            /// {@inheritDoc}
            ///
            /// @throws IllegalStateException if the payload no longer walks as it did when it was parsed
            @Override
            public void replay(ByteBuffer payload, UnitVisitor visitor) {
                try {
                    parser.walk(payload, visitor);
                } catch (PayloadFormatException exception) {
                    throw new IllegalStateException("aggregation payload changed since it was parsed", exception);
                }
            }
        }
    }

    /// The visitor of [#units(ByteBuffer)], which keeps every unit as a [Unit].
    private static final class UnitCollector implements UnitVisitor {
        /// The NAL unit header size of the format.
        private final int headerSize;

        /// The units passed so far.
        private final List<Unit> units = new ArrayList<>(1);

        /// Creates a collector for a format whose NAL unit headers are `headerSize` bytes long.
        UnitCollector(int headerSize) {
            this.headerSize = headerSize;
        }

        @Override
        public void whole(ByteBuffer payload, int offset, int length, int don) {
            units.add(new Unit.Whole(payload.slice(offset, length), don(don)));
        }

        @Override
        public void detached(int header, ByteBuffer payload, int offset, int length, int don) {
            var nal = ByteBuffer.allocate(headerSize + length);
            for (var index = headerSize - 1; index >= 0; index--) {
                nal.put((byte) (header >>> 8 * index));
            }
            nal.put(payload.slice(offset, length));
            units.add(new Unit.Whole(nal.flip().asReadOnlyBuffer(), don(don)));
        }

        @Override
        public void fragment(int header, boolean start, boolean end, ByteBuffer payload, int offset, int length,
                             int don) {
            units.add(new Unit.Fragment(header, headerSize, start, end, payload.slice(offset, length), don(don)));
        }

        /// {@return a decoding order number as the units hold it}
        private static OptionalInt don(int don) {
            return don == NO_DON ? OptionalInt.empty() : OptionalInt.of(don);
        }
    }

    /// The visitor of [NalDepacketizer#parse(RtpPacket,DependencyDescriptor)], reused from packet to packet, which
    /// reads the headers in place, works out the boundaries and records the unit structure.
    private final class Recorder implements UnitVisitor {
        /// The position of the payload walked, which recorded offsets are relative to.
        private int base;

        /// The units seen in the payload.
        private int count;

        /// Whether the first unit begins an access unit.
        private boolean start;

        /// Whether a unit is a random access picture's slice or a sequence parameter set.
        private boolean keyFrame;

        /// The temporal layer of the last unit.
        private int temporal;

        /// The first unit when it is detached or a fragment, else `null`: a whole unit in place is in [#wholes].
        private Units first;

        /// The header of the first whole unit in place.
        private int firstHeader;

        /// Whether every whole unit in place carries a decoding order number.
        private boolean numbered;

        /// The offset, length and decoding order number of every whole unit in place, in turn.
        private int[] wholes = new int[12];

        /// Forgets the payload walked before.
        void reset(int base) {
            this.base = base;
            count = 0;
            start = false;
            keyFrame = false;
            temporal = 0;
            first = null;
            numbered = true;
        }

        /// {@return the unit structure of the payload walked}
        Units units() {
            if (first != null) {
                return first;
            }
            return count == 1 ? new Units.Whole(headerSize(), firstHeader, true, wholes[0], wholes[1], wholes[2])
                    : new Units.Aggregate(NalDepacketizer.this, numbered);
        }

        @Override
        public void whole(ByteBuffer payload, int offset, int length, int don) {
            var header = headerSize() == 1 ? Payloads.u8(payload, offset) : Payloads.u16(payload, offset);
            if (3 * count + 3 > wholes.length) {
                wholes = Arrays.copyOf(wholes, 2 * wholes.length);
            }
            wholes[3 * count] = offset - base;
            wholes[3 * count + 1] = length;
            wholes[3 * count + 2] = don;
            if (count == 0) {
                firstHeader = header;
            }
            numbered &= don != NO_DON;
            unit(header, length > headerSize() ? Payloads.u8(payload, offset + headerSize()) : -1, true);
        }

        @Override
        public void detached(int header, ByteBuffer payload, int offset, int length, int don) {
            first = new Units.Whole(headerSize(), header, false, offset - base, length, don);
            unit(header, length > 0 ? Payloads.u8(payload, offset) : -1, true);
        }

        @Override
        public void fragment(int header, boolean starts, boolean ends, ByteBuffer payload, int offset, int length,
                             int don) {
            first = new Units.Fragment(headerSize(), header, starts, ends, offset - base, length, don);
            unit(header, length > 0 ? Payloads.u8(payload, offset) : -1, starts);
        }

        /// Takes one unit's header, the byte after it (`-1` when there is none) and whether it starts its NAL unit.
        private void unit(int header, int next, boolean starts) {
            var type = type(header);
            keyFrame |= isRandomAccess(type) || type == spsType();
            temporal = temporalId(header);
            if (count++ == 0) {
                start = starts && startsAccessUnit(header, next);
            }
        }
    }

    /// The visitor [#parse(RtpPacket,DependencyDescriptor)] reuses; a depacketizer is not safe for concurrent use.
    private final Recorder recorder = new Recorder();

    /// {@return the NAL unit type of a NAL unit header, as [Unit.Fragment#header()] holds one}
    abstract int type(int header);

    /// {@return the header size}
    abstract int headerSize();

    /// {@return the NAL unit header at the start of a NAL unit, big-endian in the low [#headerSize()] bytes}
    ///
    /// @param nal a NAL unit holding at least the header
    final int header(ByteBuffer nal) {
        var position = nal.position();
        return headerSize() == 1 ? Payloads.u8(nal, position) : Payloads.u16(nal, position);
    }

    /// {@return the NAL unit type of a NAL unit}
    final int type(ByteBuffer nal) {
        return type(header(nal));
    }

    /// {@return the sequence parameter set type}
    abstract int spsType();

    /// {@return whether a type is a random access picture's slice}
    abstract boolean isRandomAccess(int type);

    /// {@return whether a NAL unit begins an access unit}
    ///
    /// @param header the NAL unit header
    /// @param next   the first byte after the header, `-1` when the unit, or the fragment read, ends there
    abstract boolean startsAccessUnit(int header, int next);

    /// {@return the resolution of a sequence parameter set}
    abstract Optional<Resolution> resolution(ByteBuffer sps);

    /// {@return the temporal layer of a NAL unit header}
    abstract int temporalId(int header);

    /// {@return the metadata of an access unit}
    abstract FrameMetadata metadata(boolean randomAccess, int temporalId, List<Integer> types,
                                    Optional<Resolution> resolution);

    @Override
    public final ParsedPacket parse(RtpPacket packet, DependencyDescriptor descriptor)
            throws PayloadFormatException {
        var payload = packet.payload();
        recorder.reset(payload.position());
        walk(payload, recorder);
        return ParsedPacket.of(packet, recorder.start, packet.marker(), false, recorder.keyFrame, 0,
                recorder.temporal, descriptor, recorder.units());
    }

    /// One NAL unit of an access unit: its first bytes, then the fragments it continues with.
    ///
    /// A whole NAL unit is all head. A fragmented one is its reconstructed header followed by the data of its
    /// fragments, still views of the packets, so it is copied once, into the frame.
    ///
    /// @param head the NAL unit, or for a fragmented one its reconstructed header, at least the NAL header
    /// @param tail the data that follows `head`, empty for a whole NAL unit
    /// @param size the length of the NAL unit, `head` and `tail` together
    private record Nal(ByteBuffer head, List<ByteBuffer> tail, int size) {
        /// {@return a whole NAL unit}
        static Nal whole(ByteBuffer nal) {
            return new Nal(nal, List.of(), nal.remaining());
        }

        /// {@return the NAL unit in one buffer, joining a fragmented one}
        ByteBuffer joined() {
            if (tail.isEmpty()) {
                return head;
            }
            var bytes = new byte[size];
            write(bytes, 0);
            return ByteBuffer.wrap(bytes).asReadOnlyBuffer();
        }

        /// {@return the first bytes of the NAL unit, at most `max` of them, in one buffer}
        ByteBuffer prefix(int max) {
            if (tail.isEmpty() || head.remaining() >= max) {
                return head;
            }
            var bytes = new byte[Math.min(max, size)];
            var at = Math.min(head.remaining(), bytes.length);
            head.get(head.position(), bytes, 0, at);
            for (var index = 0; index < tail.size() && at < bytes.length; index++) {
                var data = tail.get(index);
                var count = Math.min(data.remaining(), bytes.length - at);
                data.get(data.position(), bytes, at, count);
                at += count;
            }
            return ByteBuffer.wrap(bytes);
        }

        /// Copies the NAL unit into an array.
        void write(byte[] out, int at) {
            head.get(head.position(), out, at, head.remaining());
            at += head.remaining();
            for (var index = 0; index < tail.size(); index++) {
                var data = tail.get(index);
                data.get(data.position(), out, at, data.remaining());
                at += data.remaining();
            }
        }
    }

    /// The visitor that adds the NAL units of an aggregation packet, all whole and in place, to an access unit being
    /// assembled.
    ///
    /// @param nals the NAL units of the access unit
    /// @param dons the decoding order number of each of `nals`
    private record AggregateCollector(List<Nal> nals, List<Integer> dons) implements UnitVisitor {
        @Override
        public void whole(ByteBuffer payload, int offset, int length, int don) {
            nals.add(Nal.whole(payload.slice(offset, length)));
            dons.add(don);
        }

        @Override
        public void detached(int header, ByteBuffer payload, int offset, int length, int don) {
            throw new IllegalStateException("detached NAL unit in an aggregation packet");
        }

        @Override
        public void fragment(int header, boolean start, boolean end, ByteBuffer payload, int offset, int length,
                             int don) {
            throw new IllegalStateException("fragment in an aggregation packet");
        }
    }

    @Override
    public final EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
        Payloads.checkRun(packetsOfOneFrame);
        // Whole NAL units and the data of fragments stay views of the packets, which outlive this call, until frame
        // copies each byte once into the access unit
        var nals = new ArrayList<Nal>();
        var dons = new ArrayList<Integer>();
        List<ByteBuffer> pending = null;
        var pendingHeader = 0;
        var pendingSize = 0L;
        var pendingDon = NO_DON;
        for (var index = 0; index < packetsOfOneFrame.size(); index++) {
            var parsed = packetsOfOneFrame.get(index);
            var units = unitsOf(parsed);
            var payload = parsed.packet().payload();
            var base = payload.position();
            switch (units) {
                case Units.Whole whole -> {
                    if (pending != null) {
                        throw new PayloadFormatException("NAL unit inside an unfinished fragmented NAL unit");
                    }
                    var data = payload.slice(base + whole.offset(), whole.length());
                    nals.add(whole.inPlace() ? Nal.whole(data) : detached(whole.header(), data));
                    dons.add(whole.don());
                }
                case Units.Aggregate aggregate -> {
                    if (pending != null) {
                        throw new PayloadFormatException("NAL unit inside an unfinished fragmented NAL unit");
                    }
                    aggregate.replay(payload, new AggregateCollector(nals, dons));
                }
                case Units.Fragment fragment -> {
                    if (fragment.start()) {
                        if (pending != null) {
                            throw new PayloadFormatException("fragmentation unit restarted before its end");
                        }
                        pending = new ArrayList<>();
                        pendingHeader = fragment.header();
                        pendingSize = headerSize();
                        pendingDon = fragment.don();
                    } else if (pending == null) {
                        throw new PayloadFormatException("fragmentation unit without its start");
                    }
                    pending.add(payload.slice(base + fragment.offset(), fragment.length()));
                    pendingSize += fragment.length();
                    if (pendingSize > Integer.MAX_VALUE) {
                        throw new PayloadFormatException("fragmented NAL unit too large");
                    }
                    if (fragment.end()) {
                        var nal = new Nal(ByteBuffer.wrap(headerBytes(pendingHeader)).asReadOnlyBuffer(), pending,
                                (int) pendingSize);
                        // A parameter set is parsed and remembered whole; it is small
                        nals.add(parameterSets.isParameterSet(type(pendingHeader)) ? Nal.whole(nal.joined()) : nal);
                        dons.add(pendingDon);
                        pending = null;
                    }
                }
            }
        }
        if (pending != null) {
            throw new PayloadFormatException("fragmentation unit without its end");
        }
        decodingOrder(nals, dons);
        return build(nals, packetsOfOneFrame.getFirst().packet().timestamp());
    }

    /// {@return a whole NAL unit whose header is apart from the rest in the payload: `header`, then `rest`, joined
    /// at once when it is a parameter set, which is parsed and remembered whole}
    private Nal detached(int header, ByteBuffer rest) {
        var nal = new Nal(ByteBuffer.wrap(headerBytes(header)).asReadOnlyBuffer(), List.of(rest),
                headerSize() + rest.remaining());
        return parameterSets.isParameterSet(type(header)) ? Nal.whole(nal.joined()) : nal;
    }

    /// {@return a new array holding a NAL unit header of the format, from its big-endian value}
    private byte[] headerBytes(int header) {
        var length = headerSize();
        var bytes = new byte[length];
        for (var index = 0; index < length; index++) {
            bytes[index] = (byte) (header >>> 8 * (length - 1 - index));
        }
        return bytes;
    }

    /// Builds the frame of one access unit from its NAL units in decoding order, inserting the parameter sets a
    /// random access picture lacks.
    ///
    /// @param nals      the NAL units, header included, in decoding order
    /// @param timestamp the RTP timestamp of the access unit
    /// @return the frame, owning its bytes
    /// @throws PayloadFormatException if `nals` is empty
    final EncodedFrame frame(List<ByteBuffer> nals, long timestamp) throws PayloadFormatException {
        var units = new ArrayList<Nal>(nals.size());
        for (var index = 0; index < nals.size(); index++) {
            units.add(Nal.whole(nals.get(index)));
        }
        return build(units, timestamp);
    }

    /// Builds the frame of one access unit, as [#frame(List,long)] does, copying every byte of it once.
    ///
    /// @param nals the NAL units in decoding order, whose heads hold at least the NAL header and, for a parameter
    ///             set, the whole unit; the list is changed
    private EncodedFrame build(List<Nal> nals, long timestamp) throws PayloadFormatException {
        if (nals.isEmpty()) {
            throw new PayloadFormatException("access unit without NAL units");
        }
        NalParameterSets.AccessUnitSets present = null;
        List<ByteBuffer> slices = List.of();
        var firstRandomAccess = -1;
        var resolution = Optional.<Resolution>empty();
        var temporal = 0;
        for (var i = 0; i < nals.size(); i++) {
            var nal = nals.get(i);
            var header = header(nal.head());
            var type = type(header);
            if (parameterSets.isParameterSet(type)) {
                var set = parameterSets.remember(nal.head(), type);
                if (set != null) {
                    if (present == null) {
                        present = new NalParameterSets.AccessUnitSets();
                    }
                    present.add(set);
                    if (set.resolution().isPresent()) {
                        resolution = set.resolution();
                    }
                }
            } else if (isRandomAccess(type)) {
                if (firstRandomAccess < 0) {
                    firstRandomAccess = i;
                    slices = new ArrayList<>(2);
                }
                slices.add(nal.prefix(SLICE_HEADER_BYTES));
            }
            temporal = temporalId(header);
        }
        var keyFrame = false;
        if (firstRandomAccess >= 0) {
            var needs = parameterSets.resolve(present == null ? new NalParameterSets.AccessUnitSets() : present,
                    slices);
            keyFrame = needs.complete();
            if (needs.resolution().isPresent()) {
                resolution = needs.resolution();
            }
            for (var set : needs.missing()) {
                // A set goes before the first carried set that may name it, which is parsed against it
                var order = parameterSets.order(type(set));
                var at = firstRandomAccess;
                for (var index = 0; index < firstRandomAccess; index++) {
                    if (parameterSets.order(type(header(nals.get(index).head()))) > order) {
                        at = index;
                        break;
                    }
                }
                nals.add(at, Nal.whole(set));
                firstRandomAccess++;
            }
        }
        var types = new ArrayList<Integer>(nals.size());
        var total = 0L;
        for (var index = 0; index < nals.size(); index++) {
            total += NalUnits.START_CODE.length + nals.get(index).size();
        }
        if (total > Integer.MAX_VALUE - 8) {
            throw new PayloadFormatException("access unit too large");
        }
        var out = new byte[(int) total];
        var at = 0;
        for (var index = 0; index < nals.size(); index++) {
            var nal = nals.get(index);
            System.arraycopy(NalUnits.START_CODE, 0, out, at, NalUnits.START_CODE.length);
            at += NalUnits.START_CODE.length;
            nal.write(out, at);
            at += nal.size();
            types.add(type(nal.head()));
        }
        return new EncodedFrame(MediaKind.VIDEO, ByteBuffer.wrap(out), timestamp, keyFrame,
                Optional.empty(), metadata(firstRandomAccess >= 0, temporal, types,
                resolution.isPresent() ? resolution : parameterSets.lastResolution()), codec, VideoPresentation.none());
    }

    /// Puts NAL units that carry decoding order numbers back in decoding order: by their 16-bit numbers relative to
    /// the first one, keeping the transmission order of equal numbers; units without numbers keep their order.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7798.html#section-6 RFC 7798 section 6: Packetization Rules
    private static <T> void decodingOrder(List<T> nals, List<Integer> dons) {
        if (dons.isEmpty() || dons.contains(-1)) {
            return;
        }
        var base = dons.getFirst();
        var order = new ArrayList<Integer>(nals.size());
        for (var index = 0; index < nals.size(); index++) {
            order.add(index);
        }
        order.sort(java.util.Comparator.comparingInt(index -> (short) (dons.get(index) - base)));
        var sorted = new ArrayList<T>(nals.size());
        for (var index : order) {
            sorted.add(nals.get(index));
        }
        nals.clear();
        nals.addAll(sorted);
    }
}
