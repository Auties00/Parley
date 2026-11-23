package com.github.auties00.parley.dtls;

import java.util.Objects;

/// The SRTP master keys a DTLS-SRTP handshake exported, already assigned to the local and the remote direction.
///
/// The exporter output, `client_key || server_key || client_salt || server_salt` (RFC 5764 section 4.2), is split by
/// role: the DTLS client protects its media with the client key and salt and the server with the server ones. The
/// local pair keys an SRTP context that protects outgoing packets and the remote pair one that unprotects incoming
/// packets, both with [SrtpProfile#suite()] of [#profile()].
///
/// The key material is secret: the record copies it in and out, compares it by content, and [#hashCode()] and
/// [#toString()] leave it out. A [DtlsTransport] wipes its own copy once it closes or fails; the instances it hands
/// out are the caller's, who calls [#wipe()] once it has keyed its SRTP contexts.
///
/// @param profile    the negotiated protection profile
/// @param localKey   the master key of the media this endpoint sends
/// @param localSalt  the master salt of the media this endpoint sends
/// @param remoteKey  the master key of the media the peer sends
/// @param remoteSalt the master salt of the media the peer sends
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
public record DtlsSrtpKeys(SrtpProfile profile, byte[] localKey, byte[] localSalt, byte[] remoteKey, byte[] remoteSalt) {
    /// Creates the keys, copying them.
    ///
    /// @param profile    the negotiated protection profile
    /// @param localKey   the master key of the media this endpoint sends
    /// @param localSalt  the master salt of the media this endpoint sends
    /// @param remoteKey  the master key of the media the peer sends
    /// @param remoteSalt the master salt of the media the peer sends
    public DtlsSrtpKeys {
        Objects.requireNonNull(profile, "profile cannot be null");
        localKey = localKey.clone();
        localSalt = localSalt.clone();
        remoteKey = remoteKey.clone();
        remoteSalt = remoteSalt.clone();
    }

    /// {@return a copy of the master key of the media this endpoint sends}
    @Override
    public byte[] localKey() {
        return localKey.clone();
    }

    /// {@return a copy of the master salt of the media this endpoint sends}
    @Override
    public byte[] localSalt() {
        return localSalt.clone();
    }

    /// {@return a copy of the master key of the media the peer sends}
    @Override
    public byte[] remoteKey() {
        return remoteKey.clone();
    }

    /// {@return a copy of the master salt of the media the peer sends}
    @Override
    public byte[] remoteSalt() {
        return remoteSalt.clone();
    }

    /// {@return whether another object holds the same profile and key material}
    ///
    /// @param other the object to compare with
    @Override
    public boolean equals(Object other) {
        return other instanceof DtlsSrtpKeys that && profile == that.profile
                && java.security.MessageDigest.isEqual(localKey, that.localKey)
                && java.security.MessageDigest.isEqual(localSalt, that.localSalt)
                && java.security.MessageDigest.isEqual(remoteKey, that.remoteKey)
                && java.security.MessageDigest.isEqual(remoteSalt, that.remoteSalt);
    }

    /// {@return a hash of the profile alone}
    ///
    /// The key material stays out of it, so a hash that reaches a log or a map's layout reveals nothing of the keys;
    /// keys of one profile collide, which is harmless where a session holds a single pair.
    @Override
    public int hashCode() {
        return profile.hashCode();
    }

    /// {@return a copy whose arrays are its own, so wiping this one leaves it intact}
    DtlsSrtpKeys copy() {
        return new DtlsSrtpKeys(profile, localKey, localSalt, remoteKey, remoteSalt);
    }

    /// Overwrites the key material this instance holds with zeros, for an owner done with the keys; the accessors
    /// return zeros afterwards, and a second call has no effect. Copies taken earlier through the accessors are their
    /// holders' to wipe.
    public void wipe() {
        Handshake.wipe(localKey, localSalt, remoteKey, remoteSalt);
    }

    /// {@return the profile, without the key material}
    @Override
    public String toString() {
        return "DtlsSrtpKeys[profile=" + profile + "]";
    }
}
