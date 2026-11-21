package com.github.auties00.parley.stun;

import java.util.List;

/// Signals that a STUN client transaction failed because its authentic response carried comprehension-required
/// attributes this implementation does not understand.
///
/// RFC 8489 sections 7.3.3 and 7.3.4 treat such a response, success or error, as the failure of its transaction, so
/// the transaction ends at once instead of retransmitting.
///
/// @see StunClientTransactions
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
public final class StunUnknownAttributeException extends StunException {
    /// The unknown comprehension-required attribute types, in the order the response carried them.
    private final List<Integer> types;

    /// Creates the exception.
    ///
    /// @param message the detail message
    /// @param types   the unknown comprehension-required attribute types
    public StunUnknownAttributeException(String message, List<Integer> types) {
        super(message);
        this.types = List.copyOf(types);
    }

    /// {@return the unmodifiable unknown comprehension-required attribute types the response carried, never empty
    /// when raised by [StunClientTransactions]}
    public List<Integer> types() {
        return types;
    }
}
