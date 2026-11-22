package com.github.auties00.parley.net;

/// A range of UDP and TCP ports, both ends included, that sockets are bound in instead of an ephemeral port, as a
/// server behind a firewall that opens only some ports needs.
///
/// {@snippet lang = java :
/// var stack = NetworkStack.system(Thread.ofVirtual().factory()).withPortRange(new PortRange(40000, 40999));
/// }
///
/// @param min the lowest port, from `1` to `65535`
/// @param max the highest port, from `min` to `65535`
/// @see NetworkStack#withPortRange(PortRange)
public record PortRange(int min, int max) {
    /// The highest port number.
    private static final int MAX_PORT = 65535;

    /// Creates a range.
    ///
    /// @param min the lowest port
    /// @param max the highest port
    /// @throws IllegalArgumentException if `min` is below `1`, `max` is above `65535`, or `min` exceeds `max`
    public PortRange {
        if (min < 1 || max > MAX_PORT || min > max) {
            throw new IllegalArgumentException("invalid port range " + min + "-" + max);
        }
    }

    /// {@return the number of ports in the range}
    public int size() {
        return max - min + 1;
    }

    /// {@return whether `port` is in the range}
    ///
    /// @param port the port
    public boolean contains(int port) {
        return port >= min && port <= max;
    }
}
