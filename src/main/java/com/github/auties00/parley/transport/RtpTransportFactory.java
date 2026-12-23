package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsTransport;

/// Creates the [RtpTransport] a peer connection carries a transport's RTP and RTCP over, once its DTLS handshake
/// negotiated an SRTP profile.
///
/// The default, [#dtlsSrtp()], is [SrtpTransport#dtlsSrtp(DtlsTransport,SrtpOptions)]. An application that wraps or
/// replaces it, to count, inspect or rewrite packets, to add an outer protection layer, or to key SRTP from another
/// source than the handshake, gives the connection a factory of its own:
///
/// {@snippet lang = java :
/// var configuration = Configuration.builder()
///         .packetClassifier(PacketClassifier.builder(PacketClassifier.RFC7983)
///                 .route(9, 9, PacketClassifier.CUSTOM_BASE)
///                 .build())
///         .rtpTransportFactory((dtls, options) -> {
///             var transport = SrtpTransport.dtlsSrtp(dtls, options);
///             transport.setOtherReceiver(controlReceiver); // the datagrams of the custom class
///             return transport;
///         })
///         .build();
/// }
///
/// @implSpec An implementation returns a transport that receives from `dtls`'s
/// [media path][DtlsTransport#mediaPath()] and sends through it, typically one built over `dtls`, and honours
/// `options` where it protects with SRTP: the connection decides cryptex there from the negotiation. The connection
/// owns the returned transport and closes it with the DTLS transport it was created for. It calls the factory on the
/// thread that completed the handshake, once per handshake, so the factory must not block.
@FunctionalInterface
public interface RtpTransportFactory {
    /// {@return the transport for the RTP of `dtls`}
    ///
    /// @param dtls    the DTLS transport, connected, with an SRTP profile negotiated
    /// @param options the SRTP settings the connection negotiated
    RtpTransport create(DtlsTransport dtls, SrtpOptions options);

    /// {@return the factory of [SrtpTransport#dtlsSrtp(DtlsTransport,SrtpOptions)], the same instance on every call}
    static RtpTransportFactory dtlsSrtp() {
        return DtlsSrtpFactory.INSTANCE;
    }
}

/// The holder of the factory [RtpTransportFactory#dtlsSrtp()] returns.
final class DtlsSrtpFactory {
    /// The factory keying SRTP from the handshake.
    static final RtpTransportFactory INSTANCE = SrtpTransport::dtlsSrtp;

    private DtlsSrtpFactory() {
    }
}
