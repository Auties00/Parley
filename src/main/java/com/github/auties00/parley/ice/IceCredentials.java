package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunKey;

import java.util.Objects;

/// The credentials an ICE agent checks a peer with: the peer's username fragment, which the `USERNAME` of every
/// connectivity check starts with, and the key that signs the `MESSAGE-INTEGRITY` of those checks and verifies their
/// responses.
///
/// The two factories are the only ways to create credentials, so the weaker form is always chosen by name.
/// [#strict(IceParameters)] takes them from the peer's `a=ice-ufrag` and `a=ice-pwd`, validated as RFC 8839 requires:
/// this is what [IceAgent#setRemoteParameters(IceParameters)] uses. [#lenient(String,byte\[\])] accepts what a peer
/// outside SDP may hand out instead, such as a relay or a gateway that issues tokens: a username fragment of any
/// printable ASCII characters, padded base64 included, and a key of raw bytes of any length, which need not be the
/// UTF-8 form of an `ice-char` password.
///
/// Lenient credentials authenticate checks exactly as strict ones do: the key still signs and verifies every check.
/// They only accept values RFC 8839 would refuse, so a peer that mints short or low-entropy credentials is checked
/// with them as they are. The randomness of the credentials, and so the protection against an attacker who guesses
/// them, is then the peer's responsibility: an application chooses them only for a peer that requires them.
///
/// Two credentials are equal when their username fragments and keys are, whichever factory created them;
/// [#toString()] never shows the key.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
public final class IceCredentials {
    /// The peer's username fragment, printable ASCII without a colon.
    private final String usernameFragment;

    /// The short-term key of the peer's checks.
    private final StunKey integrityKey;

    /// Creates credentials from values the factories validated.
    ///
    /// @param usernameFragment the username fragment
    /// @param integrityKey     the key
    private IceCredentials(String usernameFragment, StunKey integrityKey) {
        this.usernameFragment = usernameFragment;
        this.integrityKey = integrityKey;
    }

    /// {@return the credentials of the peer's ICE parameters: its username fragment and the key of its password}
    ///
    /// @param parameters the peer's parameters, validated by [IceParameters]
    public static IceCredentials strict(IceParameters parameters) {
        Objects.requireNonNull(parameters, "parameters cannot be null");
        return new IceCredentials(parameters.usernameFragment(), parameters.key());
    }

    /// {@return credentials RFC 8839 would refuse: any printable username fragment and a raw key}
    ///
    /// The username fragment is held to what any connectivity check can carry: printable ASCII without the colon that
    /// separates the two fragments of a `USERNAME`, at most [IceParameters#MAX_UFRAG_LENGTH] characters.
    ///
    /// @param usernameFragment the username fragment, printable ASCII without a colon, padded base64 included
    /// @param rawKey           the bytes that key `MESSAGE-INTEGRITY` as they are, at least one, copied
    /// @throws IllegalArgumentException if the username fragment is empty, longer than
    ///                                  [IceParameters#MAX_UFRAG_LENGTH] characters, or holds a character outside
    ///                                  `!` to `~` or a colon, or the key is empty
    public static IceCredentials lenient(String usernameFragment, byte[] rawKey) {
        Objects.requireNonNull(usernameFragment, "usernameFragment cannot be null");
        Objects.requireNonNull(rawKey, "rawKey cannot be null");
        if (usernameFragment.isEmpty() || usernameFragment.length() > IceParameters.MAX_UFRAG_LENGTH) {
            throw new IllegalArgumentException("the username fragment must hold 1 to " + IceParameters.MAX_UFRAG_LENGTH
                    + " characters");
        }
        for (var index = 0; index < usernameFragment.length(); index++) {
            var character = usernameFragment.charAt(index);
            if (character < '!' || character > '~' || character == ':') {
                throw new IllegalArgumentException("invalid character in the username fragment");
            }
        }
        return new IceCredentials(usernameFragment, new StunKey(rawKey));
    }

    /// {@return the peer's username fragment, which the `USERNAME` of every check this agent sends starts with}
    public String usernameFragment() {
        return usernameFragment;
    }

    /// {@return the short-term key that signs the checks sent to the peer and verifies their responses}
    public StunKey integrityKey() {
        return integrityKey;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof IceCredentials that
                && usernameFragment.equals(that.usernameFragment)
                && integrityKey.equals(that.integrityKey);
    }

    @Override
    public int hashCode() {
        return 31 * usernameFragment.hashCode() + integrityKey.hashCode();
    }

    @Override
    public String toString() {
        return "IceCredentials[usernameFragment=" + usernameFragment + ", integrityKey=" + integrityKey + "]";
    }
}
