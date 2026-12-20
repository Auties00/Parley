package com.github.auties00.parley.ice;

/// How a controlling [IceAgent] nominates the pair media flows on.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html#section-8.1.1 RFC 8445 section 8.1.1: Nominating Pairs
/// @spec https://www.rfc-editor.org/rfc/rfc5245.html#section-8.1.1.2 RFC 5245 section 8.1.1.2: Aggressive Nomination
public enum Nomination {
    /// Regular nomination (RFC 8445): the agent checks pairs without `USE-CANDIDATE`, then repeats the check of the
    /// best valid pair with it. Nomination takes one round trip more than [#AGGRESSIVE], and the agent may wait a
    /// moment for a better pair before nominating.
    REGULAR,

    /// Aggressive nomination (RFC 5245): every connectivity check carries `USE-CANDIDATE`, so the first pair that
    /// succeeds is nominated and selected at once, and a pair of higher priority that succeeds later takes over. It
    /// suits a peer that is known to be reachable on one candidate, such as a relay or a server, and peers that answer
    /// nothing but nominating checks. RFC 8445 deprecated it because both agents may then disagree on the pair for a
    /// moment while several succeed; a controlled agent of this library follows either form.
    AGGRESSIVE
}
