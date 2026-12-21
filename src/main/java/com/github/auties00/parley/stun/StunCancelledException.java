package com.github.auties00.parley.stun;

/// Signals that a STUN client transaction ended because the application cancelled it before a response arrived.
///
/// @see StunClientTransactions#cancel(StunTransactionId)
public final class StunCancelledException extends StunException {
    /// Creates the exception.
    ///
    /// @param message the detail message
    public StunCancelledException(String message) {
        super(message);
    }
}
