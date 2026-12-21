package com.github.auties00.parley.rtp.rtcp;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Objects;

/// The [RtcpPacketDecoder]s an application adds to Parley's RTCP parser, keyed by packet type and format, and
/// optionally by a 4-byte identifier.
///
/// A registry is an immutable value given to each place that parses RTCP (the RTP session's builder, or
/// [RtcpPacket#parseCompound(ByteBuffer, RtcpCodecRegistry)]), never a global table, so two sessions of one process
/// may read the same vendor format differently. It is consulted only for packets Parley does not model, the ones that would
/// otherwise parse as an [UnknownRtcp], and for application-defined packets (`APP`, type 204) before they parse as an
/// [App]: a registry cannot replace the decoding of a report, a source description, a `BYE`, an extended report or a
/// built-in feedback message, and [Builder#decoder(int, int, RtcpPacketDecoder)] refuses such a key.
///
/// # Keys
///
/// - **Type and format:** the 8-bit packet type and the 5-bit count field, which is the feedback message type
///   (`FMT`) of a feedback packet and the subtype of an `APP` packet.
/// - **Identifier:** optionally, the 32 bits after the packet's SSRC fields: the first word of the feedback control
///   information of a feedback packet (types 205 and 206, at offset 12, where REMB carries `"REMB"`), the name of an
///   `APP` packet and the word after the sender SSRC of any other type (offset 8). [#identifier(String)] spells one
///   from four ASCII characters.
///
/// A packet takes the decoder of its type, format and identifier, else the decoder of its type and format alone,
/// else it parses as Parley would without the registry. Application-layer feedback of type 206 and format 15 that is
/// not a REMB is free for the registry; a REMB is not.
///
/// # Cost
///
/// The decoders are resolved when the registry is built into a table indexed by `packetType << 5 | format`, so
/// resolving a packet's decoder is one array load and, for keys with identifiers, a scan of the identifiers registered
/// for that type and format, without allocating. The built-in packets never reach the table.
///
/// # Threading
///
/// Immutable, and safe for use by several threads at once; its decoders are called concurrently (see
/// [RtcpPacketDecoder]). Two registries are equal when they hold equal decoders under the same keys, whatever the
/// order they were registered in.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1 RFC 3550 section 6.1: RTCP Packet Format
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-6.1 RFC 4585 section 6.1: Common Packet Format for Feedback Messages
public final class RtcpCodecRegistry {
    /// The registry without decoders.
    private static final RtcpCodecRegistry EMPTY = new RtcpCodecRegistry(new Slot[0], 0);

    /// The index of the identifier of a feedback packet: after the common header, the sender SSRC and the media SSRC.
    private static final int FEEDBACK_IDENTIFIER_OFFSET = 12;

    /// The index of the identifier of any other packet: after the common header and the sender SSRC.
    private static final int IDENTIFIER_OFFSET = 8;

    /// The decoders by `packetType << 5 | format`, up to the highest packet type registered; `null` where none is.
    private final Slot[] table;

    /// The number of decoders registered.
    private final int count;

    /// Creates a registry from its table, which it takes without copying.
    private RtcpCodecRegistry(Slot[] table, int count) {
        this.table = table;
        this.count = count;
    }

    /// {@return the registry without decoders, with which every packet parses as Parley models it}
    public static RtcpCodecRegistry empty() {
        return EMPTY;
    }

    /// {@return a builder of a registry without decoders}
    public static Builder builder() {
        return new Builder();
    }

    /// {@return the identifier spelled by `name`, its four ASCII characters as a big-endian 32-bit value}
    ///
    /// @param name the identifier, such as `"REMB"`
    /// @throws IllegalArgumentException if `name` is not four ASCII characters
    public static int identifier(String name) {
        Objects.requireNonNull(name, "name cannot be null");
        if (name.length() != 4) {
            throw new IllegalArgumentException("an identifier is four ASCII characters: " + name);
        }
        var identifier = 0;
        for (var index = 0; index < 4; index++) {
            var character = name.charAt(index);
            if (character > 0x7F) {
                throw new IllegalArgumentException("an identifier is four ASCII characters: " + name);
            }
            identifier = identifier << 8 | character;
        }
        return identifier;
    }

    /// {@return the number of decoders registered}
    public int size() {
        return count;
    }

    /// Decodes a packet through its registered decoder.
    ///
    /// @param type   the packet type
    /// @param format the count or format field
    /// @param packet the compound packet, big-endian
    /// @param offset the index of the packet's first byte
    /// @param length the packet's length, header included, padding excluded
    /// @return the decoded packet, or `null` when no decoder is registered for it or its decoder declined it
    /// @throws RtcpFormatException if the decoder found the packet malformed or failed on it
    CustomRtcp decode(int type, int format, ByteBuffer packet, int offset, int length) throws RtcpFormatException {
        var index = type << 5 | format;
        if (index >= table.length) {
            return null;
        }
        var slot = table[index];
        if (slot == null) {
            return null;
        }
        var decoder = slot.fallback;
        var identifiers = slot.identifiers;
        if (identifiers.length > 0) {
            var at = identifierOffset(type);
            if (length >= at + 4) {
                var identifier = packet.getInt(offset + at);
                for (var candidate = 0; candidate < identifiers.length; candidate++) {
                    if (identifiers[candidate] == identifier) {
                        decoder = slot.identified[candidate];
                        break;
                    }
                }
            }
        }
        if (decoder == null) {
            return null;
        }
        try {
            return decoder.decode(packet, offset, length);
        } catch (RtcpFormatException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new RtcpFormatException("the decoder of RTCP packet type " + type + " format " + format
                    + " failed", exception);
        }
    }

    /// {@return the index of the identifier within a packet of `type`}
    private static int identifierOffset(int type) {
        return type == RtcpPacket.TRANSPORT_FEEDBACK || type == RtcpPacket.PAYLOAD_FEEDBACK
                ? FEEDBACK_IDENTIFIER_OFFSET : IDENTIFIER_OFFSET;
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof RtcpCodecRegistry that) || count != that.count || table.length != that.table.length) {
            return false;
        }
        for (var index = 0; index < table.length; index++) {
            var slot = table[index];
            var thatSlot = that.table[index];
            if (slot == null ? thatSlot != null : !slot.sameAs(thatSlot)) {
                return false;
            }
        }
        return true;
    }

    @Override
    public int hashCode() {
        var hash = count;
        for (var index = 0; index < table.length; index++) {
            var slot = table[index];
            if (slot != null) {
                hash = 31 * hash + index ^ slot.hash();
            }
        }
        return hash;
    }

    /// {@return the number of decoders registered}
    @Override
    public String toString() {
        return "RtcpCodecRegistry[decoders=" + count + "]";
    }

    /// The decoders of one packet type and format.
    private static final class Slot {
        /// The identifiers registered, in registration order.
        int[] identifiers = new int[0];

        /// The decoder of each identifier, at the same index.
        RtcpPacketDecoder<?>[] identified = new RtcpPacketDecoder<?>[0];

        /// The decoder of the type and format without an identifier, or `null`.
        RtcpPacketDecoder<?> fallback;

        /// {@return whether `other` holds equal decoders under the same identifiers, in any order}
        boolean sameAs(Slot other) {
            if (other == null || !Objects.equals(fallback, other.fallback)
                    || identifiers.length != other.identifiers.length) {
                return false;
            }
            for (var index = 0; index < identifiers.length; index++) {
                var found = false;
                for (var candidate = 0; candidate < other.identifiers.length; candidate++) {
                    if (other.identifiers[candidate] == identifiers[index]) {
                        found = identified[index].equals(other.identified[candidate]);
                        break;
                    }
                }
                if (!found) {
                    return false;
                }
            }
            return true;
        }

        /// {@return a hash of the decoders, independent of the order of the identifiers}
        int hash() {
            var hash = Objects.hashCode(fallback);
            for (var index = 0; index < identifiers.length; index++) {
                hash += identifiers[index] ^ identified[index].hashCode();
            }
            return hash;
        }

        /// {@return a copy whose arrays the builder may grow without changing a built registry}
        Slot copy() {
            var copy = new Slot();
            copy.identifiers = identifiers.clone();
            copy.identified = identified.clone();
            copy.fallback = fallback;
            return copy;
        }
    }

    /// Builds an [RtcpCodecRegistry].
    ///
    /// Not thread-safe.
    public static final class Builder {
        /// The decoders registered so far, by `packetType << 5 | format`.
        private Slot[] table = new Slot[0];

        /// The number of decoders registered so far.
        private int count;

        private Builder() {
        }

        /// Registers the decoder of every packet of `packetType` and `format` that no identifier-keyed decoder takes.
        ///
        /// @param packetType the packet type, `0..255`
        /// @param format     the count or feedback format field, `0..31`
        /// @param decoder    the decoder
        /// @return this builder
        /// @throws IllegalArgumentException if a value is out of range, Parley decodes the key itself, or a decoder is
        ///                                  already registered for it
        public Builder decoder(int packetType, int format, RtcpPacketDecoder<?> decoder) {
            Objects.requireNonNull(decoder, "decoder cannot be null");
            checkKey(packetType, format);
            if (builtIn(packetType, format)) {
                throw new IllegalArgumentException("Parley decodes RTCP packet type " + packetType + " format "
                        + format + " itself");
            }
            var slot = slot(packetType, format);
            if (slot.fallback != null) {
                throw new IllegalArgumentException("a decoder is already registered for RTCP packet type "
                        + packetType + " format " + format);
            }
            slot.fallback = decoder;
            count++;
            return this;
        }

        /// Registers the decoder of the packets of `packetType` and `format` that carry `identifier` (see
        /// [RtcpCodecRegistry]'s keys).
        ///
        /// @param packetType the packet type, `0..255`
        /// @param format     the count or feedback format field, `0..31`
        /// @param identifier the 32-bit identifier, as [RtcpCodecRegistry#identifier(String)] spells one
        /// @param decoder    the decoder
        /// @return this builder
        /// @throws IllegalArgumentException if a value is out of range, Parley decodes the key itself (`"REMB"` in
        ///                                  application-layer feedback among them), or a decoder is already
        ///                                  registered for it
        public Builder decoder(int packetType, int format, int identifier, RtcpPacketDecoder<?> decoder) {
            Objects.requireNonNull(decoder, "decoder cannot be null");
            checkKey(packetType, format);
            if (builtIn(packetType, format) || packetType == RtcpPacket.PAYLOAD_FEEDBACK && format == Remb.FORMAT
                    && identifier == Remb.IDENTIFIER) {
                throw new IllegalArgumentException("Parley decodes RTCP packet type " + packetType + " format "
                        + format + " identifier 0x" + Integer.toHexString(identifier) + " itself");
            }
            var slot = slot(packetType, format);
            for (var known : slot.identifiers) {
                if (known == identifier) {
                    throw new IllegalArgumentException("a decoder is already registered for RTCP packet type "
                            + packetType + " format " + format + " identifier 0x" + Integer.toHexString(identifier));
                }
            }
            var size = slot.identifiers.length;
            slot.identifiers = Arrays.copyOf(slot.identifiers, size + 1);
            slot.identifiers[size] = identifier;
            slot.identified = Arrays.copyOf(slot.identified, size + 1);
            slot.identified[size] = decoder;
            count++;
            return this;
        }

        /// {@return the registry, independent of later calls on this builder}
        public RtcpCodecRegistry build() {
            if (count == 0) {
                return EMPTY;
            }
            var copy = new Slot[table.length];
            for (var index = 0; index < table.length; index++) {
                copy[index] = table[index] == null ? null : table[index].copy();
            }
            return new RtcpCodecRegistry(copy, count);
        }

        /// {@return the slot of the key, created and the table grown as needed}
        private Slot slot(int packetType, int format) {
            var index = packetType << 5 | format;
            if (index >= table.length) {
                table = Arrays.copyOf(table, (packetType + 1) << 5);
            }
            var slot = table[index];
            if (slot == null) {
                slot = new Slot();
                table[index] = slot;
            }
            return slot;
        }

        private static void checkKey(int packetType, int format) {
            if (packetType < 0 || packetType > 255) {
                throw new IllegalArgumentException("packetType must be in 0..255: " + packetType);
            }
            if (format < 0 || format > 31) {
                throw new IllegalArgumentException("format must be in 0..31: " + format);
            }
        }

        /// {@return whether Parley decodes every packet of `packetType` and `format` itself}
        private static boolean builtIn(int packetType, int format) {
            return switch (packetType) {
                case RtcpPacket.SENDER_REPORT, RtcpPacket.RECEIVER_REPORT, RtcpPacket.SOURCE_DESCRIPTION,
                     RtcpPacket.BYE, RtcpPacket.EXTENDED_REPORT -> true;
                case RtcpPacket.TRANSPORT_FEEDBACK -> format == Nack.FORMAT
                        || format == CongestionControlFeedback.FORMAT || format == TransportFeedback.FORMAT;
                case RtcpPacket.PAYLOAD_FEEDBACK -> format == PictureLossIndication.FORMAT
                        || format == FullIntraRequest.FORMAT;
                default -> false;
            };
        }
    }
}
