package com.github.auties00.parley.datachannel;

import java.nio.ByteBuffer;

/// Reaches the delivery of a [DataChannelDatagramTransport] from a benchmark outside its package, so the layers
/// above a datagram view are measured without the SCTP association below it.
public final class DatagramViewAccess {
    private DatagramViewAccess() {
    }

    /// Hands one message to the view as the association's delivery does.
    ///
    /// @param view         the view
    /// @param ppid         the message's payload protocol identifier
    /// @param payload      the message, between its position and limit; its position is not changed
    /// @param arrivalNanos the arrival time passed to the view's receiver
    public static void deliver(DataChannelDatagramTransport view, long ppid, ByteBuffer payload, long arrivalNanos) {
        view.deliver(ppid, payload, arrivalNanos);
    }
}
