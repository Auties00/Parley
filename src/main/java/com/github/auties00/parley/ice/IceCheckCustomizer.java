package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunMessage;

import java.net.InetSocketAddress;
import java.util.List;

/// Adds attributes to the connectivity checks an [IceAgent] sends and answers, and decides which authentic checks it
/// answers, for a peer that expects more than RFC 8445 asks for: a relay that wants its token in every check, a
/// vendor extension that carries network information, a `SOFTWARE` attribute.
///
/// Every method has a default that changes nothing, so an implementation overrides only what it needs; [#NONE] is
/// the customizer an agent has unless [IceAgent.Builder#checkCustomizer(IceCheckCustomizer)] sets another. The agent
/// writes the attributes a customizer returns after its own and before `MESSAGE-INTEGRITY` and `FINGERPRINT`, which
/// it always appends last; attributes of those two types in the returned lists are ignored. A
/// [StunAttribute.Custom] attribute is encoded by the codec of the agent's
/// [STUN dialect][IceAgent.Builder#stunDialect(com.github.auties00.parley.stun.StunDialect)].
///
/// {@snippet lang = java :
/// // a relay that wants its token, attribute 0xC011, in every check
/// final class RelayTokenCustomizer implements IceCheckCustomizer {
///     private final ByteBuffer token;
///
///     RelayTokenCustomizer(ByteBuffer token) {
///         this.token = token;
///     }
///
///     @Override
///     public List<StunAttribute> requestAttributes(IceCandidatePair pair, boolean useCandidate) {
///         return List.of(new StunAttribute.Unknown(0xC011, token));
///     }
/// }
///
/// IceAgent agent = IceAgent.builder()
///         .stunDialect(relayDialect)                 // declares 0xC011 known
///         .checkCustomizer(new RelayTokenCustomizer(token))
///         .build();
/// }
///
/// # Threading
///
/// The agent calls a customizer on its timer and reading threads with its lock held, so a customizer must not block
/// or call the agent; the checks of the agent, and the packets of its sockets, wait for it.
///
/// # Errors
///
/// A customizer never stops the agent. When [#requestAttributes(IceCandidatePair,boolean)] or
/// [#responseAttributes(StunMessage,InetSocketAddress)] throws, or returns attributes the agent cannot encode (a
/// [StunAttribute.Custom] without a codec in the agent's dialect, or one whose codec fails), the agent logs it and
/// sends the check or the answer without the customizer's attributes. When
/// [#acceptRequest(StunMessage,InetSocketAddress)] throws, the agent logs it and drops the request.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
public interface IceCheckCustomizer {
    /// The customizer that adds nothing and answers every authentic check, the agent's default.
    IceCheckCustomizer NONE = new IceCheckCustomizer() {
    };

    /// {@return the attributes to add to a Binding request the agent sends on `pair`, a connectivity check or a
    /// consent check; empty by default}
    ///
    /// The agent writes `USERNAME`, `PRIORITY`, `ICE-CONTROLLING` or `ICE-CONTROLLED`, and `USE-CANDIDATE` before
    /// them. The request is built once and retransmitted unchanged, so this is called once per check, not once per
    /// transmission.
    ///
    /// @param pair         the pair the check is sent on
    /// @param useCandidate whether the request nominates the pair with `USE-CANDIDATE`
    default List<StunAttribute> requestAttributes(IceCandidatePair pair, boolean useCandidate) {
        return List.of();
    }

    /// {@return whether the agent answers an authentic Binding request; `true` by default}
    ///
    /// The agent asks once the request's `MESSAGE-INTEGRITY` verified under the local password. A refused request is
    /// dropped as if it never arrived: it is not answered, it triggers no check, reveals no peer-reflexive candidate
    /// and nominates nothing, and the peer's retransmissions are asked about again.
    ///
    /// @param request the request, decoded in the agent's dialect and valid only during the call
    /// @param source  the transport address it came from
    default boolean acceptRequest(StunMessage request, InetSocketAddress source) {
        return true;
    }

    /// {@return the attributes to add to the success response the agent sends to an authentic Binding request;
    /// empty by default}
    ///
    /// The agent writes `XOR-MAPPED-ADDRESS` before them. Error responses carry none.
    ///
    /// @param request the request the response answers, decoded in the agent's dialect and valid only during the
    ///                call
    /// @param source  the transport address the request came from, which the response goes to
    default List<StunAttribute> responseAttributes(StunMessage request, InetSocketAddress source) {
        return List.of();
    }
}
