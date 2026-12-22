package com.github.auties00.parley.transport;

import java.util.Arrays;
import java.util.Objects;
import java.util.Set;

/// How an [SrtpTransport] keyed from outside DTLS protects what it sends and unprotects what it receives.
///
/// The keys come from the application, for any key management that is not DTLS-SRTP or SDES: a protocol of its own,
/// a key server, a group key, a recorder or a test. Three forms exist:
///
/// - [Directional]: one master key for what this side sends and another for what the peer sends, the form of
///   DTLS-SRTP and SDES and the only one RFC 3711 considers safe for two parties.
/// - [Symmetric]: one master key for both directions, as a group key or a middlebox that shares one key with every
///   participant uses. It is a weaker form, chosen explicitly: see its documentation.
/// - [PerSource]: one master key for what this side sends and one per remote sender, chosen by an [SrtpKeyResolver],
///   as multi-party SRTP and end-to-end keys carried through a relay use.
/// - [Split]: one keying for RTP and another for RTCP, as a setup that keys media end to end and terminates RTCP at a
///   relay uses.
///
/// {@snippet lang = java :
/// var keying = SrtpKeying.directional(
///         SrtpMasterKey.of(SrtpCryptoSuite.AEAD_AES_128_GCM, localKey, localSalt),
///         SrtpMasterKey.of(SrtpCryptoSuite.AEAD_AES_128_GCM, remoteKey, remoteSalt));
/// var srtp = SrtpTransport.keyed(path, keying, SrtpOptions.DEFAULT);
/// }
///
/// Whatever the form, the transport keeps a separate crypto context per direction, SSRC and kind of traffic: the
/// rollover counters, SRTCP indexes and replay windows of what it sends never mix with those of what it receives.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
public sealed interface SrtpKeying permits SrtpKeying.Single, SrtpKeying.Split {
    /// A keying of one kind of traffic, RTP or RTCP, in both directions: the forms a [Split] combines.
    sealed interface Single extends SrtpKeying permits Directional, Symmetric, PerSource {
    }

    /// One master key for what this side sends and another for what the peer sends.
    ///
    /// @param local  the master key of the packets this side sends
    /// @param remote the master key of the packets the peer sends, of the same suite
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
    record Directional(SrtpMasterKey local, SrtpMasterKey remote) implements Single {
        /// Checks the keys.
        ///
        /// Two keys with the same master key and master salt are refused: both directions would then share every
        /// session key, so every packet this side sends, reflected back, would authenticate as the peer's, and two
        /// sources with one SSRC would reuse a keystream. Keys that differ in either part derive independent session
        /// keys (RFC 3711 section 4.3), so a key management that shares one salt between directions is accepted.
        /// [Symmetric] is the form for one key in both directions.
        ///
        /// @param local  the master key of what this side sends
        /// @param remote the master key of what the peer sends
        /// @throws IllegalArgumentException if the keys belong to different suites or have the same master key and
        ///                                  salt
        /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-4.3 RFC 3711 section 4.3: Key Derivation
        public Directional {
            Objects.requireNonNull(local, "local cannot be null");
            Objects.requireNonNull(remote, "remote cannot be null");
            if (local.suite() != remote.suite()) {
                throw new IllegalArgumentException("the local key is for " + local.suite() + " and the remote one for "
                        + remote.suite());
            }
            if (local.sameMaterialAs(remote)) {
                throw new IllegalArgumentException("the local and remote keys have the same master key and salt");
            }
        }
    }

    /// One master key for both directions, the keying of a group key (RFC 3711 section 9.1) or of a middlebox that
    /// shares one key with every participant.
    ///
    /// This form is weaker than [Directional], and the transport guards against the two attacks it opens:
    ///
    /// - **Reflection.** A packet this side sent, sent back to it, authenticates under the shared key. The transport
    ///   drops, counted as a replay, a received RTP packet whose SSRC is one this side sends RTP from, and a received
    ///   RTCP packet whose sender SSRC is one this side sends RTP or RTCP from.
    /// - **Keystream and nonce reuse.** Two senders that protect with one key and one SSRC encrypt with the same
    ///   keystream for equal indexes. Under a counter-mode suite a passive eavesdropper then learns the XOR of their
    ///   plaintexts; under an AEAD suite the initialization vector repeats too (RFC 7714 sections 8.1 and 9.1),
    ///   which lets an eavesdropper recover the authentication key and forge packets under the shared key. The
    ///   transport refuses, with an [java.io.IOException], to send RTP from an SSRC it received authenticated RTP
    ///   from, or RTCP from a sender SSRC it received authenticated RTP or RTCP from; it drops, counted as a replay,
    ///   authenticated RTP from an SSRC it sends RTP from and authenticated RTCP from a sender SSRC it sends RTP or
    ///   RTCP from.
    ///
    /// [#sharedSsrcs()] lifts the guard from the SSRCs it lists, of either kind, and only those: an application lists
    /// an SSRC that both sides legitimately send from, such as a feedback SSRC every participant of a group sends RTCP
    /// from, or the SSRC of a stream a relay echoes back to its sender. Every sender of a listed SSRC protects under
    /// the same keystream for equal indexes, which exposes the XOR of their plaintexts to any eavesdropper, not only
    /// to the other key holders: an application lists an SSRC only for content it does not consider confidential.
    /// Under an AEAD suite a listed SSRC would also give away the authentication key, so this form refuses any listed
    /// SSRC with an AEAD suite.
    ///
    /// Every holder of the key can forge packets from any participant: the shared key authenticates the group, never
    /// a member of it.
    ///
    /// @param key         the master key of both directions
    /// @param sharedSsrcs the SSRCs exempt from the guard, unmodifiable, each from `0` to `2^32 - 1`; usually empty
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-9.1 RFC 3711 section 9.1: SSRC collision and two-time pad
    /// @spec https://www.rfc-editor.org/rfc/rfc7714.html#section-8.1 RFC 7714 section 8.1: SRTP IV Formation for AES-GCM
    /// @spec https://www.rfc-editor.org/rfc/rfc7714.html#section-9.1 RFC 7714 section 9.1: SRTCP IV Formation for AES-GCM
    record Symmetric(SrtpMasterKey key, Set<Long> sharedSsrcs) implements Single {
        /// Checks the key and copies the exempt SSRCs.
        ///
        /// @param key         the master key of both directions
        /// @param sharedSsrcs the SSRCs exempt from the guard
        /// @throws IllegalArgumentException if an exempt value is not an SSRC, or an SSRC is exempt under an AEAD
        ///                                  suite
        public Symmetric {
            Objects.requireNonNull(key, "key cannot be null");
            sharedSsrcs = Set.copyOf(sharedSsrcs);
            for (var ssrc : sharedSsrcs) {
                if (ssrc < 0 || ssrc > 0xFFFFFFFFL) {
                    throw new IllegalArgumentException("not an SSRC: " + ssrc);
                }
            }
            if (!sharedSsrcs.isEmpty() && key.suite().policy().isAead()) {
                throw new IllegalArgumentException("an SSRC shared under " + key.suite()
                        + " would repeat its nonces and give away its authentication key");
            }
        }

        /// {@return the exempt SSRCs, sorted, for the guard to search}
        long[] sortedSharedSsrcs() {
            var sorted = new long[sharedSsrcs.size()];
            var index = 0;
            for (var ssrc : sharedSsrcs) {
                sorted[index++] = ssrc;
            }
            Arrays.sort(sorted);
            return sorted;
        }
    }

    /// One master key for what this side sends and one per remote source for what the peers send, each chosen by an
    /// [SrtpKeyResolver] when the source's first packet arrives.
    ///
    /// The resolver is consulted once per new SSRC, never per packet, under the rules [SrtpKeyResolver] states; a
    /// source it leaves unkeyed has its packets dropped and counted as authentication failures until it keys the
    /// source. Each source keeps its own rollover counter and replay window under its own key, and
    /// [SrtpTransport#rekey(SrtpKeying, java.time.Duration)] moves every source the transport keyed to the key a new
    /// resolver returns for it, keeping both.
    ///
    /// A source whose key the resolver returns has the protection of [Directional], provided the key is the source's
    /// own: a key shared by several senders gives every holder the power to forge the others' packets, and two senders
    /// that share a key and an SSRC reuse its keystream, as [Symmetric] describes. The transport refuses a resolved key
    /// equal to the local one, so that this side's packets reflected back never authenticate as a peer's.
    ///
    /// Each SSRC the resolver keys is remembered until a rekey finds it has no state left, so that the rekey can move
    /// it; the transport remembers at most as many as it can hold state for, and refuses to key new sources past that
    /// until the next rekey. A resolver that keys any SSRC it is asked about, rather than the senders it expects, lets
    /// a flood of packets with invented SSRCs fill that table and lock out new senders: such a key belongs in
    /// [Directional] or [Symmetric] instead.
    ///
    /// In a [Split] it keys either kind of traffic, beside a part of another form; the guard of a [Symmetric] part
    /// applies as that form describes, and tracks the RTP SSRCs of the per-source part.
    ///
    /// @apiNote Experimental in 0.x.
    /// @param local  the master key of the packets this side sends
    /// @param remote the resolver of the master key of each remote source
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
    record PerSource(SrtpMasterKey local, SrtpKeyResolver remote) implements Single {
        /// Checks the arguments.
        ///
        /// @param local  the master key of the packets this side sends
        /// @param remote the resolver of the master key of each remote source
        public PerSource {
            Objects.requireNonNull(local, "local cannot be null");
            Objects.requireNonNull(remote, "remote cannot be null");
        }
    }

    /// One keying for RTP and another for RTCP.
    ///
    /// The transport protects and unprotects each kind with the contexts of its own keying, and guards whichever part
    /// is [Symmetric] as that form describes; the RTP SSRCs the guard tracks are those of the RTP traffic in either
    /// case, since RTCP reports are sent from them, and the exempt SSRCs are those of both parts. The protection overhead the transport reports is the larger of
    /// the two parts'.
    ///
    /// @param rtp  the keying of RTP
    /// @param rtcp the keying of RTCP
    record Split(Single rtp, Single rtcp) implements SrtpKeying {
        /// Checks the parts.
        ///
        /// @param rtp  the keying of RTP
        /// @param rtcp the keying of RTCP
        public Split {
            Objects.requireNonNull(rtp, "rtp cannot be null");
            Objects.requireNonNull(rtcp, "rtcp cannot be null");
        }
    }

    /// {@return a keying with one master key per direction}
    ///
    /// @param local  the master key of what this side sends
    /// @param remote the master key of what the peer sends, of the same suite
    /// @throws IllegalArgumentException if the keys belong to different suites or have the same master key and salt
    static Directional directional(SrtpMasterKey local, SrtpMasterKey remote) {
        return new Directional(local, remote);
    }

    /// {@return a keying with one master key for both directions, guarded on every SSRC}
    ///
    /// @param key the master key of both directions
    /// @see Symmetric
    static Symmetric symmetric(SrtpMasterKey key) {
        return new Symmetric(key, Set.of());
    }

    /// {@return a keying with one master key for both directions, guarded on every SSRC but `sharedSsrcs`}
    ///
    /// @param key         the master key of both directions
    /// @param sharedSsrcs the SSRCs exempt from the guard
    /// @throws IllegalArgumentException if an exempt value is not an SSRC, or an SSRC is exempt under an AEAD suite
    /// @see Symmetric
    static Symmetric symmetric(SrtpMasterKey key, Set<Long> sharedSsrcs) {
        return new Symmetric(key, sharedSsrcs);
    }

    /// {@return a keying with one master key for what this side sends and one per remote source}
    ///
    /// @param local  the master key of what this side sends
    /// @param remote the resolver of each remote source's master key
    /// @see PerSource
    static PerSource perSource(SrtpMasterKey local, SrtpKeyResolver remote) {
        return new PerSource(local, remote);
    }

    /// {@return a keying of RTP and RTCP apart}
    ///
    /// @param rtp  the keying of RTP
    /// @param rtcp the keying of RTCP
    static Split split(Single rtp, Single rtcp) {
        return new Split(rtp, rtcp);
    }
}
