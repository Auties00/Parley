package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.RtcpFeedback;
import com.github.auties00.parley.sdp.SdpAttribute;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// The outcome of an offer/answer exchange, as the JSEP engine hands it to the [PeerBackend]: the transports to run
/// and what flows over each.
///
/// @param offerer    whether this side made the offer
/// @param transports the transports, one per BUNDLE group or unbundled media section
/// @param media      the RTP media sections that are not rejected
/// @param data       the data channel section, or an empty optional when none is negotiated
/// @param closedMids the identification tags of the sections rejected by this exchange, whose streams stop
/// @param dataRejected whether the answer rejected the data channel section the offer carried, which closes the SCTP
///                   association and its channels
record Negotiated(boolean offerer, List<Transport> transports, List<Media> media, Optional<Data> data,
                  List<String> closedMids, boolean dataRejected) {
    Negotiated {
        transports = List.copyOf(transports);
        media = List.copyOf(media);
        closedMids = List.copyOf(closedMids);
    }

    /// The local ICE credentials of a transport.
    ///
    /// @param usernameFragment the username fragment
    /// @param password         the password
    record IceCredentials(String usernameFragment, String password) {
        /// {@return the record without the password}
        @Override
        public String toString() {
            return "IceCredentials[usernameFragment=" + usernameFragment + "]";
        }
    }

    /// One transport.
    ///
    /// @param id                 the transport id: the identification tag of the section that carries it
    /// @param mids               the identification tags of the sections that use it
    /// @param remoteCarrier      the identification tag of the remote section whose transport parameters the
    ///                           transport takes: the BUNDLE tag of a group
    /// @param local              the local ICE credentials
    /// @param remote             the remote ICE credentials
    /// @param remoteLite         whether the peer is an ICE-lite agent
    /// @param candidateMids      the identification tags of the remote sections whose candidates the transport
    ///                           takes: every section of the transport, except on an answerer's BUNDLE transport,
    ///                           which takes the offer's tagged section alone (the other bundled sections of an offer
    ///                           carry the candidates of the offerer's own transports for them)
    /// @param remoteCandidates   the remote candidates signaled in the description, without the `candidate:` prefix
    /// @param remoteComplete     whether the peer signaled the end of its candidates
    /// @param remoteFingerprints the fingerprints the peer's DTLS certificate must match
    /// @param dtlsRole           the local DTLS role
    /// @param iceRole            the local ICE role
    /// @param localTlsId         the `a=tls-id` of this side for the transport, kept until its DTLS association
    ///                           restarts; written in every local description but the answer to an offer without
    ///                           one
    /// @param remoteTlsId        the `a=tls-id` the peer wrote for the transport, or an empty optional when it wrote
    ///                           none
    /// @param dtlsRestart        whether this exchange asks for a new DTLS association on a transport the previous
    ///                           exchange already ran: the peer changed its `a=tls-id`, its fingerprints or its
    ///                           `a=setup` role (RFC 8842 section 5), or, without `a=tls-id`, moved the transport to
    ///                           another section with new ICE credentials or candidate addresses (RFC 8842 section
    ///                           4); the SRTP keys and the SCTP association of the transport restart with it
    /// @param remoteMoved        whether the peer, without `a=tls-id`, moved the transport to a new one of its own
    ///                           (RFC 8842 section 4), whose ICE agent starts anew even under the same credentials
    /// @param remoteIcePacing    the interval between connectivity checks the peer asked for with `a=ice-pacing`, or
    ///                           an empty optional when it wrote none; the agent paces its checks at the larger of
    ///                           its own interval and this one (RFC 8839 section 5.5)
    /// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    record Transport(String id, List<String> mids, String remoteCarrier, IceCredentials local, IceCredentials remote,
                     boolean remoteLite,
                     List<String> candidateMids, List<String> remoteCandidates, boolean remoteComplete,
                     List<SdpAttribute.Fingerprint> remoteFingerprints, DtlsRole dtlsRole, IceRole iceRole,
                     String localTlsId, Optional<String> remoteTlsId, boolean dtlsRestart, boolean remoteMoved,
                     Optional<Duration> remoteIcePacing) {
        Transport {
            mids = List.copyOf(mids);
            candidateMids = List.copyOf(candidateMids);
            remoteCandidates = List.copyOf(remoteCandidates);
            remoteFingerprints = List.copyOf(remoteFingerprints);
        }
    }

    /// A negotiated codec with its payload type.
    ///
    /// @param payloadType    the payload type both sides use
    /// @param codec          the codec
    /// @param feedback       the feedback mechanisms both sides support
    /// @param rtxPayloadType the payload type of its retransmission stream, when RTX is negotiated for it
    record CodecEntry(int payloadType, Codec codec, List<RtcpFeedback> feedback, OptionalInt rtxPayloadType) {
        CodecEntry {
            feedback = List.copyOf(feedback);
        }
    }

    /// One local encoding, with the sources it sends on.
    ///
    /// @param rid      the RTP stream id, or an empty optional without simulcast
    /// @param ssrc     the media source
    /// @param rtxSsrc  the retransmission source, when RTX is negotiated
    /// @param fecSsrc  the FlexFEC source, signaled with `a=ssrc-group:FEC-FR` and used when FlexFEC is negotiated
    ///                 without simulcast
    /// @param encoding the encoding parameters
    record SendLayer(Optional<String> rid, long ssrc, OptionalLong rtxSsrc, OptionalLong fecSsrc,
                     Encoding encoding) {
        /// {@return this layer with `newEncoding` in place of its encoding parameters}
        SendLayer withEncoding(Encoding newEncoding) {
            return new SendLayer(rid, ssrc, rtxSsrc, fecSsrc, newEncoding);
        }

        /// {@return this layer with `oldSsrc` replaced by `newSsrc` where it is the media, the retransmission or
        /// the FlexFEC source, or this layer when it uses none of them}
        SendLayer withReplacedSsrc(long oldSsrc, long newSsrc) {
            if (ssrc == oldSsrc) {
                return new SendLayer(rid, newSsrc, rtxSsrc, fecSsrc, encoding);
            }
            if (rtxSsrc.isPresent() && rtxSsrc.getAsLong() == oldSsrc) {
                return new SendLayer(rid, ssrc, OptionalLong.of(newSsrc), fecSsrc, encoding);
            }
            if (fecSsrc.isPresent() && fecSsrc.getAsLong() == oldSsrc) {
                return new SendLayer(rid, ssrc, rtxSsrc, OptionalLong.of(newSsrc), encoding);
            }
            return this;
        }
    }

    /// One remote stream the peer announced.
    ///
    /// @param rid     the RTP stream id, or an empty optional without simulcast
    /// @param ssrc    the media source, when signaled
    /// @param rtxSsrc the retransmission source, when signaled
    /// @param fecSsrc the FlexFEC source, when signaled with `a=ssrc-group:FEC-FR`
    record ReceiveLayer(Optional<String> rid, OptionalLong ssrc, OptionalLong rtxSsrc, OptionalLong fecSsrc) {
    }

    /// The negotiated FlexFEC format.
    ///
    /// @param payloadType the payload type
    /// @param draft03     whether the format is `flexfec-03`, the draft-03 header layout browsers send, rather than
    ///                    the RFC 8627 `flexfec`
    /// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
    record Flexfec(int payloadType, boolean draft03) {
    }

    /// One RTP media section.
    ///
    /// @param transceiver     the transceiver
    /// @param mid             the identification tag
    /// @param transportId     the transport the section uses
    /// @param kind            the media kind
    /// @param direction       the negotiated direction, from this side's point of view
    /// @param codecs          the negotiated media codecs in preference order, the first one sent, each with the
    ///                        remote description's format parameters (the peer's receive preferences)
    /// @param redPayloadType  the payload type of RED, when negotiated
    /// @param redRtxPayloadType the payload type of the RTX format whose `apt` is RED, which carries the
    ///                        retransmissions of RED-wrapped packets, when negotiated
    /// @param ulpfecPayloadType the payload type of ULPFEC, when negotiated
    /// @param flexfec         the FlexFEC format, when negotiated
    /// @param telephoneEvents the negotiated telephone-event entries, in the answer's order, each with the remote
    ///                        description's format parameters: the event list the peer receives, which bounds the
    ///                        events sent (RFC 4733 section 2.5.1.1); an event is sent with the one whose clock rate
    ///                        is that of the audio codec sent (RFC 4733 section 2.1), else with the first
    /// @param formats         every negotiated payload format in the answer's order: the media codecs as in `codecs`,
    ///                        and the RTX, RED, FEC and telephone-event entries where the answer lists them
    /// @param extensions      the negotiated header extensions by id
    /// @param reducedSizeRtcp whether both sides accept reduced-size RTCP
    /// @param cname           the local canonical name
    /// @param sendLayers      the local encodings, as the peer's `a=rid recv` restrictions narrow them, empty when the
    ///                        section does not send
    /// @param receiveLayers   the remote streams, empty when the section does not receive
    /// @param remoteStreams   the stream ids the remote track belongs to
    /// @param maxBitrate      the payload bitrate in bits per second the peer asks this side to stay under when
    ///                        sending on the section: its `b=TIAS`, else its `b=AS` less an estimate of the IP, UDP,
    ///                        RTP and SRTP overhead (RFC 3890 section 6.2), from the section or else the session
    ///                        level; an empty optional when the peer set no cap
    /// @param cryptex         whether both sides wrote `a=cryptex`, so the RTP header extensions and CSRCs of the
    ///                        section are encrypted (RFC 9335)
    /// @param congestionControlFeedback whether both sides wrote `a=rtcp-fb:* ack ccfb`, so the receiver sends
    ///                        RFC 8888 congestion control feedback
    /// @param extmapAllowMixed whether both descriptions carry `a=extmap-allow-mixed`, at the session level or in the
    ///                        section, so a stream may mix the one-byte and two-byte header extension forms (RFC 8285
    ///                        section 6)
    /// @param extensionDirections the negotiated header extensions by URI, each with its direction from this side's
    ///                        point of view
    /// @param sendsRed        whether an audio section sends its media wrapped in RED: only when the peer's
    ///                        description lists RED before the codec sent, which asks for redundant audio as a
    ///                        browser does (it sends with the first codec the other side lists); RED listed after it
    ///                        is merely accepted, so the section receives RED but does not send it
    /// @param receiveFormats  `formats` as this side receives them: each with the format parameters of the local
    ///                        description, which declare what this side accepts, where it writes the payload type
    /// @param trrInterval     the shortest time between two regular RTCP reports the peer's `a=rtcp-fb:... trr-int`
    ///                        asks for, zero when it names none or one longer than five seconds (RFC 4585 section
    ///                        4.2, RFC 8834 section 7)
    /// @param rtcpBandwidth   the RTCP bandwidth in bits per second the peer's `b=RS` and `b=RR` lines give, their
    ///                        sum, from the section or else the session level; an empty optional when the peer wrote
    ///                        not both, or a sum below [JsepEngine#MIN_RTCP_BANDWIDTH] (RFC 3556 section 2, RFC 8834
    ///                        section 7)
    /// @param sendRestrictions the peer's `a=rid recv` lines that narrowed `sendLayers`, by RTP stream id, which the
    ///                        sender applies to its own encodings until the next answer replaces them (RFC 8851)
    /// @spec https://www.rfc-editor.org/rfc/rfc3890.html RFC 3890: A Transport Independent Bandwidth Modifier for the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc9335.html RFC 9335: Completely Encrypting RTP Header Extensions and Contributing Sources
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
    /// @spec https://www.rfc-editor.org/rfc/rfc3556.html RFC 3556: Session Description Protocol (SDP) Bandwidth Modifiers for RTP Control Protocol (RTCP) Bandwidth
    /// @spec https://www.rfc-editor.org/rfc/rfc8834.html RFC 8834: Media Transport and Use of RTP in WebRTC
    /// @spec https://www.rfc-editor.org/rfc/rfc8851.html RFC 8851: RTP Payload Format Restrictions
    record Media(RtpTransceiver transceiver, String mid, String transportId, MediaKind kind,
                 TransceiverDirection direction, List<CodecEntry> codecs, OptionalInt redPayloadType,
                 OptionalInt redRtxPayloadType, OptionalInt ulpfecPayloadType, Optional<Flexfec> flexfec,
                 List<CodecEntry> telephoneEvents, List<CodecEntry> formats, Map<Integer, URI> extensions, boolean reducedSizeRtcp, String cname, List<SendLayer> sendLayers,
                 List<ReceiveLayer> receiveLayers, List<String> remoteStreams, OptionalLong maxBitrate,
                 boolean cryptex, boolean congestionControlFeedback, boolean extmapAllowMixed,
                 Map<URI, TransceiverDirection> extensionDirections, boolean sendsRed,
                 List<CodecEntry> receiveFormats, Duration trrInterval, OptionalLong rtcpBandwidth,
                 Map<String, SdpAttribute.Rid> sendRestrictions) {
        Media {
            codecs = List.copyOf(codecs);
            telephoneEvents = List.copyOf(telephoneEvents);
            formats = List.copyOf(formats);
            receiveFormats = List.copyOf(receiveFormats);
            extensions = Map.copyOf(extensions);
            extensionDirections = Map.copyOf(extensionDirections);
            sendLayers = List.copyOf(sendLayers);
            receiveLayers = List.copyOf(receiveLayers);
            remoteStreams = List.copyOf(remoteStreams);
            sendRestrictions = Map.copyOf(sendRestrictions);
        }

        /// {@return the negotiated codec an encoding sends: the one its `codec` member names, or the first
        /// negotiated codec when it names none or one not negotiated; the section has at least one codec}
        CodecEntry codecFor(Optional<Codec> wanted) {
            if (wanted.isPresent()) {
                for (var entry : codecs) {
                    if (CodecCatalog.matches(entry.codec(), wanted.get())) {
                        return entry;
                    }
                }
            }
            return codecs.getFirst();
        }

        /// {@return the telephone-event entry whose clock rate is `clockRate`, the only one RFC 4733 section 2.1
        /// lets share an SSRC with an audio codec of that rate}
        ///
        /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
        Optional<CodecEntry> telephoneEventFor(int clockRate) {
            return telephoneEvents.stream().filter(event -> event.codec().clockRate() == clockRate).findFirst();
        }
    }

    /// The data channel section.
    ///
    /// @param mid                  the identification tag
    /// @param transportId          the transport the section uses
    /// @param localPort            the local SCTP port
    /// @param remotePort           the remote SCTP port
    /// @param localMaxMessageSize  the largest message this side accepts
    /// @param remoteMaxMessageSize the peer's `a=max-message-size`, `0` for no limit; empty when the section has none,
    ///                             which RFC 8841 reads as 64 KiB
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    record Data(String mid, String transportId, int localPort, int remotePort, long localMaxMessageSize,
                OptionalLong remoteMaxMessageSize) {
    }
}
