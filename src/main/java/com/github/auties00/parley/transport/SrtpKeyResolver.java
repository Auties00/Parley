package com.github.auties00.parley.transport;

/// Chooses the master key of each remote source an [SrtpTransport] keyed with [SrtpKeying.PerSource] receives from,
/// for sessions in which every sender protects its streams with a key of its own: multi-party SRTP, end-to-end keys
/// carried through a relay, and the key managements (MIKEY, EKT, MLS-derived keys) that hand out one key per sender.
///
/// The transport consults the resolver the first time a packet of an SSRC it has no key for arrives, once for the
/// SSRC's RTP and RTCP together, and never per packet: it derives the source's session keys from the answer and
/// keeps them. It consults it again only for an SSRC it forgot: one whose key it had to drop, one whose first packet
/// did not authenticate while newer sources displaced the answer, after [SrtpTransport#refreshSource(long)], and,
/// for an SSRC the resolver left unkeyed, at a packet a quarter of a second or more after that answer. A
/// [rekey][SrtpTransport#rekey(SrtpKeying, java.time.Duration)] consults the new resolver for every SSRC the transport
/// keyed and every one an earlier rekey left unkeyed; an SSRC it leaves unkeyed keeps its rollover counter and replay
/// window, so once the resolver keys it again its stream goes on where it stopped and accepts no packet twice.
///
/// {@snippet lang = java :
/// var keys = new ConcurrentHashMap<Long, SrtpMasterKey>();     // filled by the key management
/// var srtp = SrtpTransport.keyed(path,
///         SrtpKeying.perSource(localKey, keys::get),
///         SrtpOptions.DEFAULT);
/// // a sender whose key arrives after its first packets
/// keys.put(ssrc, keyOfSender);
/// srtp.refreshSource(ssrc);
/// }
///
/// # Keys
///
/// A key the resolver returns must be of the local key's suite and key derivation rate, and must differ from the local
/// key in its master key or salt: a source keyed with this side's own key would accept this side's packets reflected
/// back as the source's. A key that breaks either rule is refused as if the resolver had left the source unkeyed, and
/// logged. The transport copies the material it derives from and never wipes the returned key, so the same instance
/// may be returned for several sources and wiped by its owner once no source is keyed from it.
///
/// # Threading
///
/// The resolver runs on the thread that received the packet, while the transport holds the lock that serializes the
/// admission of new sources or, for a source a rekey left unkeyed, the lock of the source's stream, and during
/// [SrtpTransport#rekey(SrtpKeying, java.time.Duration)] on the rekeying thread with every lock of the transport held. It answers from memory, quickly, and never blocks: a resolver that waits on
/// the network stalls every packet behind it. An exception it throws is logged and treated as an unkeyed answer.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
@FunctionalInterface
public interface SrtpKeyResolver {
    /// {@return the master key of the packets the remote source `ssrc` sends, or `null` if the source is unkeyed}
    ///
    /// The packets of an unkeyed source are dropped and counted as authentication failures.
    ///
    /// @param ssrc the synchronization source, from `0` to `2^32 - 1`
    SrtpMasterKey keyFor(long ssrc);
}
