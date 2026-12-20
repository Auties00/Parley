package com.github.auties00.parley.datachannel;

import java.util.Objects;

/// The SCTP implementation an association declares itself as: the eight bytes its state cookies start with.
///
/// A state cookie is opaque to the peer, which echoes it back unchanged, so the identity changes nothing on the wire
/// beyond those bytes: its only effect is how a peer that guesses implementations from the cookie's prefix classifies
/// this side, which some stacks use to work around another implementation's quirks. An application that must look
/// like a given stack to such a peer, or reproduce a recorded `INIT ACK` byte for byte, picks that stack's identity.
///
/// @param name            a human-readable name, not blank
/// @param cookieSignature the eight bytes the state cookies start with, as a big-endian `long`; not zero
public record SctpIdentity(String name, long cookieSignature) {
    /// The identity the association declares by default: the Java port of dcSCTP it runs on, cookie prefix
    /// `jvSCTP10`.
    public static final SctpIdentity DEFAULT = of("dcsctp-java", "jvSCTP10");

    /// The usrsctp stack, cookie prefix `KAME-BSD`.
    public static final SctpIdentity USRSCTP = of("usrsctp", "KAME-BSD");

    /// The C++ dcSCTP stack, cookie prefix `dcSCTP00`.
    public static final SctpIdentity DCSCTP_CPP = of("dcsctp-cpp", "dcSCTP00");

    /// The Rust dcSCTP stack, cookie prefix `dcSCTPr0`.
    public static final SctpIdentity DCSCTP_RUST = of("dcsctp-rust", "dcSCTPr0");

    /// Validates the identity.
    ///
    /// @throws IllegalArgumentException if `name` is blank or `cookieSignature` is zero
    public SctpIdentity {
        Objects.requireNonNull(name, "name");
        if (name.isBlank()) {
            throw new IllegalArgumentException("name must not be blank");
        }
        if (cookieSignature == 0) {
            throw new IllegalArgumentException("cookieSignature must not be zero");
        }
    }

    /// {@return the identity whose cookies start with the eight ASCII characters of `asciiSignature`}
    ///
    /// @param name           a human-readable name, not blank
    /// @param asciiSignature exactly eight ASCII characters, not all `NUL`
    /// @throws IllegalArgumentException if `name` is blank, or `asciiSignature` is not eight ASCII characters or is
    ///                                  all `NUL`
    public static SctpIdentity of(String name, String asciiSignature) {
        Objects.requireNonNull(asciiSignature, "asciiSignature");
        if (asciiSignature.length() != 8) {
            throw new IllegalArgumentException("asciiSignature must be eight characters: " + asciiSignature);
        }
        var signature = 0L;
        for (var index = 0; index < 8; index++) {
            var character = asciiSignature.charAt(index);
            if (character > 0x7F) {
                throw new IllegalArgumentException("asciiSignature must be ASCII: " + asciiSignature);
            }
            signature = signature << 8 | character;
        }
        return new SctpIdentity(name, signature);
    }
}
