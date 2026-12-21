package com.github.auties00.parley.rtp;

/// How the header extension block of an RTP packet is framed: the "defined by profile" word written for each RFC 8285
/// element form, one more word accepted for each form on parse, and whether a packet without elements still carries an
/// empty block.
///
/// [#RFC8285] is the layout of the specification: one-byte elements under `0xBEDE`, two-byte elements under
/// `0x100X`, nothing else read as elements, and no block on a packet without elements. Other layouts serve peers that
/// frame the block their own way: a gateway that swaps the bytes of the profile word, a relay that expects the
/// extension bit on every packet, or a deployment whose fixed vocabulary uses a private profile word. Some such
/// deployments send the same extension block on every packet of a stream; that block is carried whole by
/// `HeaderExtensionMap.withConstantExtension(ByteBuffer)` in the `rtp.extension` package, which the stream writes in
/// place of any element.
///
/// {@snippet lang = java :
/// // one-byte elements under 0x4321, read and written, with the extension bit on every packet
/// var layout = ExtensionLayout.RFC8285.withOneByteProfile(0x4321).withAlwaysWriteExtension(true);
/// var packet = RtpPacket.parse(datagram, layout);
/// }
///
/// # Parsing
///
/// [RtpPacket#parse(ByteBuffer, ExtensionLayout)] reads the elements of a block whose profile is `0xBEDE` or
/// [#oneByteAlias()] in the one-byte form, and of one whose profile, its low four bits (the RFC 8285 "appbits")
/// ignored, is `0x100X` or [#twoByteAlias()] in the two-byte form; any other block stays opaque. An alias costs the
/// parse one `int` comparison per form, and the standard profiles are always accepted, so a layout never refuses a
/// packet a standard peer sends.
///
/// # Writing
///
/// A stream, or an [RtpPacketWriter] given the layout, writes one-byte elements under [#oneByteProfile()] and
/// two-byte elements under [#twoByteProfile()]; with [#alwaysWriteExtension()] a packet without elements carries a
/// block of no words under [#oneByteProfile()], so its extension bit is set. Each write profile is one the layout
/// reads in its own form (the standard word of the form, or its alias), so a peer that shares the layout reads back
/// what the stream writes, and a standard peer never reads a block as the other form: a one-byte profile is never a
/// `0x100X` word, a two-byte profile never a `0xBEDX` word.
///
/// @param oneByteProfile       the profile written before one-byte elements, `0..65535`; `0xBEDE` in RFC 8285
/// @param twoByteProfile       the profile written before two-byte elements, `0..65535`; `0x1000` in RFC 8285, whose
///                             low four bits are the appbits
/// @param oneByteAlias         another profile read as a block of one-byte elements, `0..65535`, or [#NO_ALIAS]
/// @param twoByteAlias         another profile read as a block of two-byte elements, its low four bits ignored,
///                             `0..65535`, or [#NO_ALIAS]
/// @param alwaysWriteExtension whether a packet without elements carries an empty block
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.3.1 RFC 3550 section 5.3.1: RTP Header Extension
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
public record ExtensionLayout(int oneByteProfile, int twoByteProfile, int oneByteAlias, int twoByteAlias,
                              boolean alwaysWriteExtension) {
    /// The value of [#oneByteAlias()] and [#twoByteAlias()] that accepts no other profile.
    public static final int NO_ALIAS = -1;

    /// The layout of RFC 8285: elements under `0xBEDE` and `0x1000`, no alias, and no block on a packet without
    /// elements.
    public static final ExtensionLayout RFC8285 = new ExtensionLayout(RtpPacket.ONE_BYTE_PROFILE,
            RtpPacket.TWO_BYTE_PROFILE, NO_ALIAS, NO_ALIAS, false);

    /// Validates the profiles.
    ///
    /// @throws IllegalArgumentException if a profile is outside `0..65535`, an alias is neither that nor [#NO_ALIAS],
    ///                                  an alias of one form is read as the other form already (the one-byte alias a
    ///                                  `0x100X` word, the two-byte alias a `0xBEDX` word, or the two aliases the same
    ///                                  word), or a write profile is not read in its own form: the one-byte profile
    ///                                  neither `0xBEDE` nor the one-byte alias, the two-byte profile neither a
    ///                                  `0x100X` word nor the two-byte alias
    public ExtensionLayout {
        checkProfile(oneByteProfile, "oneByteProfile");
        checkProfile(twoByteProfile, "twoByteProfile");
        if (oneByteAlias != NO_ALIAS) {
            checkProfile(oneByteAlias, "oneByteAlias");
            if ((oneByteAlias & 0xFFF0) == RtpPacket.TWO_BYTE_PROFILE) {
                throw new IllegalArgumentException("oneByteAlias is a two-byte profile: " + hex(oneByteAlias));
            }
        }
        if (twoByteAlias != NO_ALIAS) {
            checkProfile(twoByteAlias, "twoByteAlias");
            if ((twoByteAlias & 0xFFF0) == (RtpPacket.ONE_BYTE_PROFILE & 0xFFF0)) {
                throw new IllegalArgumentException("twoByteAlias is the one-byte profile: " + hex(twoByteAlias));
            }
            if ((oneByteAlias | 0xF) == (twoByteAlias | 0xF)) {
                throw new IllegalArgumentException("the two aliases name one profile: " + hex(oneByteAlias));
            }
        }
        if (oneByteProfile != RtpPacket.ONE_BYTE_PROFILE && oneByteProfile != oneByteAlias) {
            throw new IllegalArgumentException("oneByteProfile is not read as one-byte elements: "
                    + hex(oneByteProfile) + "; alias it, as withOneByteProfile does");
        }
        if ((twoByteProfile & 0xFFF0) != RtpPacket.TWO_BYTE_PROFILE && (twoByteProfile | 0xF) != (twoByteAlias | 0xF)) {
            throw new IllegalArgumentException("twoByteProfile is not read as two-byte elements: "
                    + hex(twoByteProfile) + "; alias it, as withTwoByteProfile does");
        }
    }

    private static void checkProfile(int profile, String name) {
        if (profile < 0 || profile > 0xFFFF) {
            throw new IllegalArgumentException(name + " must be in 0..65535: " + profile);
        }
    }

    private static String hex(int profile) {
        return String.format("0x%04X", profile);
    }

    /// {@return a copy that writes one-byte elements under `profile` and reads it as one-byte elements too}
    ///
    /// @param profile the profile, `0..65535`
    /// @throws IllegalArgumentException as the canonical constructor does
    public ExtensionLayout withOneByteProfile(int profile) {
        return new ExtensionLayout(profile, twoByteProfile,
                profile == RtpPacket.ONE_BYTE_PROFILE ? NO_ALIAS : profile, twoByteAlias, alwaysWriteExtension);
    }

    /// {@return a copy that writes two-byte elements under `profile` and reads it, its low four bits ignored, as
    /// two-byte elements too}
    ///
    /// @param profile the profile, `0..65535`
    /// @throws IllegalArgumentException as the canonical constructor does
    public ExtensionLayout withTwoByteProfile(int profile) {
        return new ExtensionLayout(oneByteProfile, profile,
                oneByteAlias, (profile & 0xFFF0) == RtpPacket.TWO_BYTE_PROFILE ? NO_ALIAS : profile,
                alwaysWriteExtension);
    }

    /// {@return a copy that sets the extension bit of every packet, as given}
    ///
    /// @param alwaysWriteExtension whether a packet without elements carries an empty block
    public ExtensionLayout withAlwaysWriteExtension(boolean alwaysWriteExtension) {
        return alwaysWriteExtension == this.alwaysWriteExtension ? this
                : new ExtensionLayout(oneByteProfile, twoByteProfile, oneByteAlias, twoByteAlias,
                alwaysWriteExtension);
    }

    /// {@return whether a block with `profile` holds one-byte elements under this layout}
    ///
    /// @param profile the "defined by profile" word of the block, `0..65535`
    public boolean isOneByte(int profile) {
        return profile == RtpPacket.ONE_BYTE_PROFILE || profile == oneByteAlias;
    }

    /// {@return whether a block with `profile` holds two-byte elements under this layout}
    ///
    /// @param profile the "defined by profile" word of the block, `0..65535`
    public boolean isTwoByte(int profile) {
        // NO_ALIAS keeps every bit set under the mask, which no 16-bit profile reaches
        return (profile & 0xFFF0) == RtpPacket.TWO_BYTE_PROFILE || (profile | 0xF) == (twoByteAlias | 0xF);
    }
}
