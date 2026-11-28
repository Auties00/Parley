package com.github.auties00.parley.datachannel;

/// A received message with the sizes the statistics and the receive bounds count it at, computed once when it is
/// decoded.
///
/// @param message the message
/// @param size    its payload size in bytes, on the wire
/// @param cost    what it counts toward the receive bounds: at least the bytes its payload takes on the heap, plus
///                [#OVERHEAD] for the objects that hold it, so even an empty message is never queued for free
record ReceivedMessage(DataChannelMessage message, int size, long cost) {
    /// The bytes charged for each received message on top of its payload: about what the message, its payload's
    /// holder and its slot in a queue take on the heap, rounded up.
    static final int OVERHEAD = 128;

    /// Creates a received message, deriving its cost from its payload.
    ///
    /// @param message the message
    /// @param size    its payload size in bytes, on the wire
    ReceivedMessage(DataChannelMessage message, int size) {
        this(message, size, costOf(message, size));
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
