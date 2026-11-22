package com.github.auties00.parley.ice;

/// The ports of the Fetch bad port list, which no connectivity or consent check may be sent to.
///
/// These ports belong to services that parse whatever reaches them as their own protocol (SMTP, SIP, IRC, X11 and
/// the like), so a peer that could aim an agent's checks at one would make the agent speak to that service on the
/// peer's behalf. WebRTC treats a remote candidate on one of them as administratively prohibited.
///
/// @spec https://fetch.spec.whatwg.org/#port-blocking Fetch Standard
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
final class BadPorts {
    /// The ports of the list, as published by the Fetch Standard.
    private static final int[] PORTS = {
            0, 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104,
            109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526,
            530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659,
            4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080
    };

    /// One bit per port up to the highest of [#PORTS], set for the ports of the list.
    private static final long[] BITS = bits();

    private BadPorts() {
        throw new AssertionError("BadPorts cannot be instantiated");
    }

    /// {@return whether `port` is on the list}
    static boolean contains(int port) {
        var word = port >>> 6;
        return port >= 0 && word < BITS.length && (BITS[word] & (1L << port)) != 0;
    }

    /// {@return the bitmap of [#PORTS]}
    private static long[] bits() {
        var bits = new long[(PORTS[PORTS.length - 1] >>> 6) + 1];
        for (var port : PORTS) {
            bits[port >>> 6] |= 1L << port;
        }
        return bits;
    }
}
