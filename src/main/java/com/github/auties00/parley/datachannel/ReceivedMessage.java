package com.github.auties00.parley.datachannel;

/// A received message with the sizes the statistics and the receive bounds count it at, computed once when it is
/// decoded, and what the wire said of it.
///
/// @param message      the message; one of a payload protocol identifier no data channel accepts is held as binary
/// @param size         its payload size in bytes, on the wire
/// @param cost         what it counts toward the receive bounds: at least the bytes its payload takes on the heap,
///                     plus [#OVERHEAD] for the objects that hold it, so even an empty message is never queued for free
/// @param ppid         the payload protocol identifier it arrived with
/// @param arrivalNanos the arrival time of the datagram that completed it, on the clock of the transport below
record ReceivedMessage(DataChannelMessage message, int size, long cost, long ppid, long arrivalNanos) {
    /// The bytes charged for each received message on top of its payload: about what the message, its payload's
    /// holder and its slot in a queue take on the heap, rounded up.
    static final int OVERHEAD = 128;

    /// Creates a received message, deriving its cost from its payload.
    ///
    /// @param message      the message
    /// @param size         its payload size in bytes, on the wire
    /// @param ppid         the payload protocol identifier it arrived with
    /// @param arrivalNanos the arrival time of the datagram that completed it
    ReceivedMessage(DataChannelMessage message, int size, long ppid, long arrivalNanos) {
        this(message, size, costOf(message, size), ppid, arrivalNanos);
    }

    /// Creates a received message of a standard payload protocol identifier, the one its kind and size give, with no
    /// known arrival time.
    ///
    /// @param message the message
    /// @param size    its payload size in bytes, on the wire
    ReceivedMessage(DataChannelMessage message, int size) {
        this(message, size, costOf(message, size), standardPpidOf(message), 0);
    }

    /// {@return whether the message carries a payload protocol identifier no pulled data channel accepts, which only
    /// a datagram view of that identifier takes}
    boolean foreign() {
        return ppid != PayloadProtocol.STRING && ppid != PayloadProtocol.BINARY
                && ppid != PayloadProtocol.STRING_EMPTY && ppid != PayloadProtocol.BINARY_EMPTY;
    }

    /// {@return the standard payload protocol identifier of `message`: string or binary, empty or not}
    private static long standardPpidOf(DataChannelMessage message) {
        return switch (message) {
            case DataChannelMessage.Binary binary -> binary.sizeBytes() == 0 ? PayloadProtocol.BINARY_EMPTY
                    : PayloadProtocol.BINARY;
            case DataChannelMessage.Text(var text) -> text.isEmpty() ? PayloadProtocol.STRING_EMPTY
                    : PayloadProtocol.STRING;
        };
    }

    /// {@return what a message of `size` payload bytes on the wire counts toward the receive bounds}
    ///
    /// A text message is charged two bytes per character unless every character was a single UTF-8 byte: a string
    /// holding any character outside Latin-1 stores each of its characters in two bytes, which its UTF-8 size
    /// understates by up to half.
    private static long costOf(DataChannelMessage message, int size) {
        var payload = switch (message) {
            case DataChannelMessage.Text(var text) -> text.length() == size ? size : Math.max(size, 2L * text.length());
            case DataChannelMessage.Binary _ -> (long) size;
        };
        return payload + OVERHEAD;
    }
}
