package com.github.auties00.parley.harness.sdp.abnf;

/// Thrown when matching reaches a rule the grammar cannot define: a prose value that names no loaded RFC, or a name no
/// module resolves. The input is then neither accepted nor rejected, and a check reports it as such.
public final class UnboundRuleException extends RuntimeException {
    /// Creates the exception.
    ///
    /// @param what the prose value or name
    UnboundRuleException(String what) {
        super("the grammar does not define " + what);
    }
}
