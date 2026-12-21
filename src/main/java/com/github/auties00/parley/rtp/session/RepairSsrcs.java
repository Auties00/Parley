package com.github.auties00.parley.rtp.session;

import java.util.Optional;

/// The repair SSRC and payload type a forward error correction configuration sends on: FlexFEC's and a custom
/// scheme's, which travel on an SSRC of their own; ULPFEC travels in RED on the media SSRC.
final class RepairSsrcs {
    private RepairSsrcs() {
        throw new AssertionError("RepairSsrcs cannot be instantiated");
    }

    /// {@return the repair SSRC of `fec`, or `-1` when it has none of its own}
    static long ssrcOf(Optional<FecConfig> fec) {
        return switch (fec.orElse(null)) {
            case FecConfig.Flexfec flexfec -> flexfec.ssrc();
            case FecConfig.Custom custom -> custom.ssrc();
            case FecConfig.Ulpfec _ -> -1;
            case null -> -1;
        };
    }

    /// {@return the payload type of the repair packets `fec` sends on an SSRC of their own, or `-1` when it has none}
    static int payloadTypeOf(Optional<FecConfig> fec) {
        return switch (fec.orElse(null)) {
            case FecConfig.Flexfec flexfec -> flexfec.payloadType();
            case FecConfig.Custom custom -> custom.payloadType();
            case FecConfig.Ulpfec _ -> -1;
            case null -> -1;
        };
    }
}
