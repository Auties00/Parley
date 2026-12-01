package com.github.auties00.parley.peer;

import com.github.auties00.parley.bytes.CharScans;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.RtcpFeedback;
import com.github.auties00.parley.sdp.Bandwidth;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.MediaDirection;
import com.github.auties00.parley.sdp.Origin;
import com.github.auties00.parley.sdp.RtpCodec;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SdpFormatException;
import com.github.auties00.parley.sdp.SdpLine;
import com.github.auties00.parley.sdp.SessionDescription;
import com.github.auties00.parley.sdp.SetupRole;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/// The JSEP offer/answer engine of a peer connection: it writes offers and answers from the transceivers, applies
/// local and remote descriptions, runs the signaling state machine and decides what the transports must do.
///
/// The engine works on SDP alone and never touches the network; [PeerConnection] holds its lock around every call and
/// forwards the outcome to the [PeerBackend].
///
/// @implNote This implementation follows RFC 9429 with the choices browsers make where the RFC leaves room: one
/// `a=group:BUNDLE` with every section, `a=setup:actpass` in every offer, `a=setup:active` in a first answer, a
/// session-wide payload type and header extension id space, and `a=ssrc` lines for a sender without simulcast. Every
/// section repeats the ICE and DTLS attributes, a bundled one with its group's values, as browsers write them, where
/// RFC 9143 section 7.1.3 keeps them in the tagged section of an answer and a subsequent offer and out of a
/// bundle-only section: Firefox 160 never completes a call whose answer, nor a renegotiation whose offer, leaves them
/// out of a bundled section. `a=rtcp-mux` and `a=rtcp-rsize` are repeated likewise, and Chrome refuses a description
/// with an RTP section that lacks `a=rtcp-mux`. The candidates go in the tagged section of a group whose sections
/// share one transport, and in every section that runs a transport of its own. Every section that runs its own
/// transport carries an `a=tls-id` of its own, kept until the peer restarts the DTLS association, except in the
/// answer to an offer that has none, which RFC 8842 section 5.3 keeps without one. Every RTP
/// section of an offer carries `a=cryptex` and `a=rtcp-fb:* ack ccfb`, which an answer echoes when offered: RFC 9335
/// and RFC 8888 make each inert unless both sides write it, so neither needs a configuration toggle.
/// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
/// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
/// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
/// @spec https://www.rfc-editor.org/rfc/rfc8853.html RFC 8853: Using Simulcast in Session Description Protocol (SDP) and RTP Sessions
/// @spec https://www.rfc-editor.org/rfc/rfc9335.html RFC 9335: Completely Encrypting RTP Header Extensions and Contributing Sources
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
/// @spec https://www.rfc-editor.org/rfc/rfc3890.html RFC 3890: A Transport Independent Bandwidth Modifier for the Session Description Protocol (SDP)
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
final class JsepEngine {
    /// The RTP profile of every media section Parley writes.
    static final String RTP_PROTOCOL = "UDP/TLS/RTP/SAVPF";
    /// The protocol of the data section Parley writes.
    static final String SCTP_PROTOCOL = "UDP/DTLS/SCTP";

    /// The protocol of a legacy data section, whose format is its SCTP port.
    private static final String LEGACY_SCTP_PROTOCOL = "DTLS/SCTP";
    /// The stream count a legacy `a=sctpmap` line announces, the value browsers wrote.
    private static final int LEGACY_SCTP_STREAMS = 1024;
    /// The ICE option that announces trickle ICE.
    private static final String TRICKLE = "trickle";
    /// The ICE option that announces an RFC 8445 agent, which RFC 8445 section 10 and RFC 9429 section 5.2.1 have
    /// every such agent write.
    private static final String ICE2 = "ice2";
    /// The SCTP port of a remote data section that names none, RFC 8841's default.
    private static final int DEFAULT_SCTP_PORT = 5000;
    /// The characters of an ICE username fragment or password.
    private static final String ICE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    /// The length of a generated `a=tls-id`, within the 20 to 255 characters RFC 8842 allows.
    private static final int TLS_ID_LENGTH = 32;
    /// The bytes an RTP packet carries beyond its payload: IPv4 (20), UDP (8), the fixed RTP header (12) and the
    /// SRTP authentication tag (10), the overhead an `AS` bandwidth includes and a `TIAS` one does not.
    static final int PACKET_OVERHEAD_BYTES = 50;
    /// The longest `trr-int` honored: RFC 8834 section 7 has an endpoint ignore a parameter that stretches the regular
    /// report interval much past the five seconds of RFC 3550.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    /// @spec https://www.rfc-editor.org/rfc/rfc8834.html RFC 8834: Media Transport and Use of RTP in WebRTC
    static final Duration MAX_TRR_INTERVAL = Duration.ofSeconds(5);
    /// The smallest RTCP bandwidth from `b=RS` and `b=RR` honored, in bits per second: two members exchanging 200-byte
    /// compound reports at it report every four seconds, within the five that RFC 8834 section 7 has an endpoint
    /// keep to.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8834.html RFC 8834: Media Transport and Use of RTP in WebRTC
    static final long MIN_RTCP_BANDWIDTH = 800;
    /// The packet rate assumed for an audio section when converting `AS` to a payload rate: one packet per 20 ms.
    static final int AUDIO_PACKETS_PER_SECOND = 50;
    /// The packet size assumed for a video section when converting `AS` to a payload rate.
    static final int VIDEO_PACKET_BYTES = 1200;
    /// The RTP profiles of DTLS-SRTP, the only ones a peer connection offers (RFC 9429 section 5.1.2).
    private static final Set<String> DTLS_SRTP_PROTOCOLS = Set.of("UDP/TLS/RTP/SAVPF", "UDP/TLS/RTP/SAVP",
            "TCP/DTLS/RTP/SAVPF", "TCP/DTLS/RTP/SAVP");
    /// The most transports an answer opens: one per accepted section outside the BUNDLE group, plus one for the group.
    ///
    /// An unbundled offer, as a `max-compat` peer sends, gets a transport per section, each an ICE agent with its own
    /// sockets, threads and TURN allocations; past this bound further unbundled sections are rejected.
    static final int MAX_TRANSPORTS = 32;
    /// The most simulcast streams a section is received or sent as, each a layer with its own RTP stream, jitter
    /// buffer and statistics; browsers send three.
    static final int MAX_SIMULCAST_LAYERS = 8;

    /// A positive decimal number of an `a=rid` restriction, an integer or with a fraction.
    private static final java.util.regex.Pattern DECIMAL = java.util.regex.Pattern.compile("[0-9]+(\\.[0-9]+)?");
    /// The characters of a generated identification tag, all SDP `token` characters.
    private static final String MID_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789";
    /// The most trickled candidates kept per section and ICE generation, twice what the ICE agent pairs
    /// ([IceAgent#MAX_REMOTE_CANDIDATES]), so the candidates the agent refuses (wildcard or multicast addresses,
    /// unknown transports) leave room for those it pairs while a peer trickling without end cannot grow the remote
    /// description, or the time to add a candidate, without bound.
    static final int MAX_TRICKLED_CANDIDATES = 2 * IceAgent.MAX_REMOTE_CANDIDATES;
    /// The longest trickled candidate accepted, in characters: a candidate with every extension Parley or a browser
    /// writes stays under 300.
    static final int MAX_CANDIDATE_LENGTH = 1024;
    /// The legacy RTP profiles an offer may name, which RFC 9429 section 5.1.3 has an answerer accept and echo, the
    /// description's `a=fingerprint` rather than the profile name deciding that DTLS-SRTP keys the media.
    private static final Set<String> LEGACY_RTP_PROTOCOLS = Set.of("RTP/SAVPF", "RTP/SAVP", "RTP/AVPF", "RTP/AVP");

    /// A description with its type, parsed.
    ///
    /// @param unwrittenMids the identification tags of sections the description carries but its text leaves out:
    ///                      those generated for a remote offer without `a=mid` (RFC 9429 section 5.10), which an
    ///                      answer to it does not write either (section 5.3.1)
    record Description(JsepType type, SessionDescription sdp, Set<String> unwrittenMids) {
        /// Describes a description whose text carries every identification tag.
        Description(JsepType type, SessionDescription sdp) {
            this(type, sdp, Set.of());
        }
    }

    /// The candidates trickled into one section for one remote ICE generation, and whether they ended.
    private static final class RemoteGeneration {
        /// The candidates without the `candidate:` prefix, in the order they were added, each once, at most
        /// [#MAX_TRICKLED_CANDIDATES].
        private final Set<String> candidates = new LinkedHashSet<>();
        /// Whether the end of candidates was trickled.
        private boolean complete;
    }

    /// One media section of an offer being written.
    ///
    /// @param kind        the media type of the section: `audio`, `video` or `application`
    /// @param transceiver the transceiver, or `null` for the data section and dead sections
    /// @param mid         the identification tag
    /// @param rejected    whether the section is rejected (port 0)
    /// @param data        whether this is the data section
    /// @param previous    the section as last negotiated, for a dead section, or `null`
    private record Slot(String kind, RtpTransceiver transceiver, String mid, boolean rejected, boolean data,
                        MediaDescription previous) {
    }

    /// The transport attributes a section of a created description carries: the ICE credentials, the DTLS setup
    /// role and the `a=tls-id` of the transport the section runs on.
    ///
    /// @param ice   the local ICE credentials
    /// @param setup the `a=setup` role
    /// @param tlsId the `a=tls-id` value
    private record SectionTransport(Negotiated.IceCredentials ice, SetupRole setup, String tlsId) {
    }

    /// A section of the most recent answer that a subsequent offer keeps, which bounds what the offer may add.
    ///
    /// @param answer  the answer
    /// @param section the section of the answer with the same identification tag
    private record Answered(SessionDescription answer, MediaDescription section) {
        /// {@return whether the section has the attribute `name`, itself or, for an IDENTICAL or TRANSPORT
        /// attribute RFC 9143 keeps in the tagged section only, through the tagged section of its BUNDLE group}
        boolean has(String name) {
            return section.hasAttribute(name) || transportSection(answer, section).hasAttribute(name);
        }
    }

    /// What a rollback restores: the transceivers and session-wide state, and the ICE gathering a local offer that
    /// restarts ICE changes (the credentials each transport gathers with, its candidates, whether it finished, and
    /// a pending [#requestIceRestart()]).
    private record Snapshot(List<RtpTransceiver> transceivers, Map<RtpTransceiver, Object[]> fields, String dataMid,
                            Negotiated.IceCredentials localIce, Map<String, Negotiated.IceCredentials> pinnedIce,
                            Map<String, Integer> payloadTypes,
                            Map<URI, Integer> extensionIds, Map<String, String> localTransportOf,
                            Map<String, Negotiated.IceCredentials> gathering, Map<String, List<String>> localCandidates,
                            Set<String> localComplete, boolean iceRestartRequested,
                            Negotiated.IceCredentials iceCredentialsToReplace) {
    }

    /// The connection.
    private final PeerConnection connection;
    /// The source of ids and credentials.
    private final SecureRandom random = new SecureRandom();
    /// The session id of every description.
    private final String sessionId;
    /// The canonical name of the RTCP streams.
    private final String cname;
    /// The id of the session's "default" media stream, which every remote track a section without `a=msid` lines
    /// carries belongs to; generated once, so the tracks of every description share it.
    private final String defaultRemoteStream;
    /// The session version of the last created description.
    private long sessionVersion = 1;
    /// The body of the last created description without its `o=` line, to tell whether the next one differs.
    private String lastCreatedBody;

    /// The signaling state.
    private SignalingState state = SignalingState.STABLE;
    /// The current local description, or `null`.
    private Description currentLocal;
    /// The pending local description, or `null`.
    private Description pendingLocal;
    /// The current remote description, or `null`.
    private Description currentRemote;
    /// The pending remote description, or `null`.
    private Description pendingRemote;
    /// The text of the last created offer, or `null`.
    private String lastCreatedOffer;
    /// The ICE credentials the transports of [#lastCreatedOffer] are drawn from, or `null`.
    private Negotiated.IceCredentials lastCreatedOfferIce;
    /// The [#pinnedIce] of [#lastCreatedOffer].
    private Map<String, Negotiated.IceCredentials> lastCreatedOfferPins = Map.of();
    /// The text of the last created answer, or `null`.
    private String lastCreatedAnswer;
    /// The ICE credentials the transports of [#lastCreatedAnswer] are drawn from, or `null`.
    private Negotiated.IceCredentials lastCreatedAnswerIce;
    /// The [#pinnedIce] of [#lastCreatedAnswer].
    private Map<String, Negotiated.IceCredentials> lastCreatedAnswerPins = Map.of();
    /// The transceiver each new identification tag of the last created offer was given to.
    private Map<String, RtpTransceiver> lastOfferAssignments = Map.of();

    /// The local ICE credentials of the last applied local description, or `null`: each local transport runs with
    /// credentials of its own drawn from them (see [#transportCredentials]), and an ICE restart replaces them.
    private Negotiated.IceCredentials localIce;
    /// The credentials the next local description uses when it does not keep [#localIce], or `null`.
    private Negotiated.IceCredentials nextIce;
    /// The credentials of the local transports that an answer restarted alone, by transport id: ICE restarts per
    /// transport (RFC 8839 section 4.4.1.1.1), so an offer that restarts some transports only gives each of them
    /// credentials of its own instead of replacing [#localIce]; empty after a description replaces [#localIce].
    private Map<String, Negotiated.IceCredentials> pinnedIce = Map.of();
    /// The credentials the next answer gives each transport it restarts alone, by transport id; an entry equal to
    /// the transport's current credentials is replaced when used.
    private final Map<String, Negotiated.IceCredentials> nextPinnedIce = new HashMap<>();
    /// Whether the application asked for an ICE restart that no applied local description carried out yet.
    private boolean iceRestartRequested;
    /// The local credentials in effect when the application asked for the pending ICE restart, or `null` for none;
    /// only a local description with other credentials carries the restart out.
    private Negotiated.IceCredentials iceCredentialsToReplace;
    /// The local DTLS role once a first answer decided it, or `null`.
    private DtlsRole dtlsRole;
    /// The local ICE role once a first answer decided it, or `null`.
    private IceRole iceRole;
    /// The sections a remote description stopped the transceivers of, whose media the connection has not stopped yet.
    private final List<String> remotelyStopped = new ArrayList<>();
    /// The transports a rollback dropped, which the connection has not closed yet.
    private final List<String> discardedTransports = new ArrayList<>();
    /// Whether this side was an ICE lite agent when [#iceRole] was decided.
    private boolean localLiteOfRole;
    /// Whether the peer was an ICE lite agent when [#iceRole] was decided.
    private boolean remoteLiteOfRole;
    /// Whether the application created a data channel.
    private boolean dataRequested;
    /// The identification tag of the data section, or `null`.
    private String dataMid;
    /// Every identification tag a local or remote description of the session has used, which a new section never
    /// takes again (a recycled section gets a new MID value, RFC 9429 section 5.2.2).
    private final Set<String> sessionMids = new HashSet<>();
    /// The configuration every local or remote description of the session gave each payload type of each media
    /// stream, by identification tag, under the keys of [#streamPayloadTypes(String)]: the first mapping of a number
    /// holds for the rest of the session (RFC 3264 section 8.3.2), even once no description lists it.
    private final Map<String, Map<Integer, String>> streamHistory = new HashMap<>();
    /// The descriptions [#describedPayloadTypes] indexed, in the order current local, pending local, current remote,
    /// pending remote, or `null` before the first index.
    private Description[] indexedDescriptions;
    /// The configuration the RTP sections of [#indexedDescriptions] give each payload type, by identification tag.
    private Map<String, Map<Integer, String>> describedPayloadTypes = Map.of();
    /// The payload type of each codec configuration, session-wide.
    private Map<String, Integer> payloadTypes = new HashMap<>();
    /// The identifier of each header extension, session-wide.
    private Map<URI, Integer> extensionIds = new HashMap<>();
    /// The extension each header extension id names in the session, as the remote descriptions and the local answers
    /// of every completed negotiation bound it, rejected sections included: an id stays with its first extension for
    /// the session's lifetime, since a peer such as libwebrtc refuses an offer that moves an id to another extension.
    private final Map<Integer, URI> boundExtensionIds = new HashMap<>();
    /// The local transport of each identification tag in the last applied local description.
    private Map<String, String> localTransportOf = new HashMap<>();
    /// The local transport each identification tag of the last applied local offer was offered on, the one whose ICE
    /// credentials and candidates the offer gave the section; an answer to the offer runs each section on it.
    private Map<String, String> offeredTransportOf = Map.of();
    /// The transports gathering, with the credentials they gather with.
    private final Map<String, Negotiated.IceCredentials> gathering = new HashMap<>();
    /// The local candidates of each transport, without the `candidate:` prefix.
    private final Map<String, List<String>> localCandidates = new LinkedHashMap<>();
    /// The transports that finished gathering.
    private final Set<String> localComplete = new HashSet<>();
    /// The trickled remote candidates of each section, by the remote username fragment of the ICE generation they
    /// belong to: only the generations of the current and the pending remote description are kept, and a
    /// description reads only the generation its own `a=ice-ufrag` names, so an ICE restart or a rollback never
    /// carries candidates or an end of candidates over to another generation.
    private final Map<String, Map<String, RemoteGeneration>> remoteCandidates = new HashMap<>();
    /// The last negotiation applied, or `null`.
    private Negotiated negotiated;
    /// What the applied provisional answer negotiated, whose transports run until the final answer, or `null`
    /// outside [SignalingState#HAVE_LOCAL_PRANSWER] and [SignalingState#HAVE_REMOTE_PRANSWER].
    private Negotiated provisional;
    /// The `a=tls-id` of each local transport written by a created description that no applied local description
    /// carries yet; cleared when a local description is applied, whose own values then hold.
    private final Map<String, String> freshTlsIds = new HashMap<>();
    /// What a rollback restores, captured when the state leaves `STABLE`.
    private Snapshot stable;

    /// Creates the engine of `connection`.
    JsepEngine(PeerConnection connection) {
        this.connection = connection;
        this.sessionId = Long.toUnsignedString(random.nextLong() >>> 2);
        this.cname = randomToken(16);
        this.defaultRemoteStream = generatedMid() + generatedMid();
    }

    /// {@return the signaling state}
    SignalingState state() {
        return state;
    }

    /// {@return the canonical name of the RTCP streams}
    String cname() {
        return cname;
    }

    /// {@return the last negotiation applied, or an empty optional before the first answer}
    Optional<Negotiated> negotiated() {
        return Optional.ofNullable(negotiated);
    }

    /// Marks the connection closed.
    void close() {
        state = SignalingState.CLOSED;
    }

    /// Requests an ICE restart at the next offer.
    ///
    /// The request stands until a local description with credentials other than the current ones, or with none, is
    /// applied, so an offer created before the request and applied after it does not cancel it. Without ICE
    /// credentials in the current or the pending local description there is nothing to replace, and the call does
    /// nothing.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    void requestIceRestart() {
        if (!carriesIce(currentLocal) && !carriesIce(pendingLocal)) {
            return;
        }
        iceRestartRequested = true;
        iceCredentialsToReplace = localIce;
    }

    /// {@return whether `description` is present and has a section with ICE credentials}
    private static boolean carriesIce(Description description) {
        return description != null && iceCredentials(description.sdp()).isPresent();
    }

    /// Clears the pending ICE restart request once a local description carries it out: one with `applied`
    /// credentials other than those to replace, or one that carries none, which has no transport left to restart.
    ///
    /// @param carried whether the description has a section with ICE credentials
    private void settleIceRestart(Negotiated.IceCredentials applied, boolean carried) {
        if (iceRestartRequested && (!carried || !applied.equals(iceCredentialsToReplace))) {
            iceRestartRequested = false;
            iceCredentialsToReplace = null;
        }
    }

    /// Records that the application created a data channel.
    void requestData() {
        dataRequested = true;
    }


    /// {@return the pending local description if any, else the current one, with the gathered candidates}
    Optional<JsepDescription> localDescription() {
        return render(pendingLocal != null ? pendingLocal : currentLocal, true);
    }

    /// {@return the current local description with the gathered candidates}
    Optional<JsepDescription> currentLocalDescription() {
        return render(currentLocal, true);
    }

    /// {@return the pending local description with the gathered candidates}
    Optional<JsepDescription> pendingLocalDescription() {
        return render(pendingLocal, true);
    }

    /// {@return the pending remote description if any, else the current one, with the trickled candidates}
    Optional<JsepDescription> remoteDescription() {
        return render(pendingRemote != null ? pendingRemote : currentRemote, false);
    }

    /// {@return whether the applied remote description, pending or current, names the `trickle` ICE option at session
    /// level or in a media section, or an empty optional before one is applied}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8840.html RFC 8840: A Session Initiation Protocol (SIP) Usage for Incremental Provisioning of Candidates for the Interactive Connectivity Establishment (Trickle ICE)
    Optional<Boolean> remoteTrickles() {
        var description = pendingRemote != null ? pendingRemote : currentRemote;
        if (description == null) {
            return Optional.empty();
        }
        var sdp = description.sdp();
        return Optional.of(sdp.media().stream().anyMatch(section -> trickles(sdp, section))
                || trickles(sdp.attributes(SdpAttribute.IceOptions.class)));
    }

    /// {@return whether a description names the `trickle` ICE option at session level or in `section`}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8840.html RFC 8840: A Session Initiation Protocol (SIP) Usage for Incremental Provisioning of Candidates for the Interactive Connectivity Establishment (Trickle ICE)
    private static boolean trickles(SessionDescription sdp, MediaDescription section) {
        return trickles(sdp.attributes(SdpAttribute.IceOptions.class))
                || trickles(section.attributes(SdpAttribute.IceOptions.class));
    }

    /// {@return whether one of the `a=ice-options` lines names the `trickle` option}
    private static boolean trickles(List<SdpAttribute.IceOptions> options) {
        return options.stream().anyMatch(option -> option.options().contains(TRICKLE));
    }

    /// {@return whether a local description is applied that gives no section a transport, so nothing gathers}
    boolean gathersNothing() {
        return (pendingLocal != null || currentLocal != null) && localTransportOf.isEmpty();
    }

    /// {@return the transport the pending local offer proposes for its data section while the exchange is in
    /// progress; an empty optional when no local offer is pending or it has no live data section}
    Optional<String> proposedDataTransport() {
        if (state != SignalingState.HAVE_LOCAL_OFFER && state != SignalingState.HAVE_REMOTE_PRANSWER
                || pendingLocal == null || dataMid == null) {
            return Optional.empty();
        }
        var section = byMid(pendingLocal.sdp()).get(dataMid);
        if (section == null || section.isRejected() || !section.media().equals("application")) {
            return Optional.empty();
        }
        return Optional.ofNullable(localTransportOf.get(dataMid));
    }

    /// {@return whether the pending local offer of [#proposedDataTransport()] puts its data section in a BUNDLE group
    /// under another tag than the current local description does, or takes it into or out of a group: a peer that
    /// keys its transports by the tag, as Chrome does, then moves the section onto another transport}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    boolean proposedDataMoves() {
        if (proposedDataTransport().isEmpty() || currentLocal == null) {
            return false;
        }
        return !dataGroupTag(currentLocal.sdp()).equals(dataGroupTag(pendingLocal.sdp()));
    }

    /// {@return the tag of the first BUNDLE group of `description` that names the data section, or an empty optional
    /// when none does or the group has no tag}
    private Optional<String> dataGroupTag(SessionDescription description) {
        for (var group : description.bundleGroups()) {
            if (group.mids().contains(dataMid)) {
                return bundleTag(description, group);
            }
        }
        return Optional.empty();
    }

    /// {@return the local transport the last applied local description gives the section `mid`, if it gives one}
    Optional<String> localTransportOf(String mid) {
        return Optional.ofNullable(localTransportOf.get(mid));
    }

    /// {@return the current remote description with the trickled candidates}
    Optional<JsepDescription> currentRemoteDescription() {
        return render(currentRemote, false);
    }

    /// {@return the pending remote description with the trickled candidates}
    Optional<JsepDescription> pendingRemoteDescription() {
        return render(pendingRemote, false);
    }

    /// Adds the candidates gathered or trickled so far to a description, and fills a local description's `m=`, `c=`
    /// and `a=rtcp` lines with the default candidate.
    private Optional<JsepDescription> render(Description description, boolean local) {
        if (description == null) {
            return Optional.empty();
        }
        if (local) {
            return Optional.of(new JsepDescription(description.type(),
                    withoutMids(withGathered(description.sdp(), localTransportOf), description.unwrittenMids())
                            .encode()));
        }
        var sections = new ArrayList<MediaDescription>();
        for (var section : description.sdp().media()) {
            var mid = section.mid().orElse(null);
            if (mid == null || section.isRejected()) {
                sections.add(section);
                continue;
            }
            var lines = new ArrayList<>(section.lines());
            var present = new HashSet<>(section.attributes("candidate"));
            var generation = remoteGeneration(mid, description.sdp(), section);
            if (generation != null) {
                for (var candidate : generation.candidates) {
                    if (present.add(candidate)) {
                        lines.add(SdpLine.attribute("candidate", candidate));
                    }
                }
                // RFC 8840 section 8.1: a session-level a=end-of-candidates already ends every section's candidates
                if (generation.complete && description.sdp().attribute(section, "end-of-candidates").isEmpty()) {
                    lines.add(SdpLine.flag("end-of-candidates"));
                }
            }
            sections.add(section.withLines(lines));
        }
        return Optional.of(new JsepDescription(description.type(), description.sdp().withMedia(sections).encode()));
    }

    /// {@return a local description with what the ICE agents gathered: each section the transport it runs on
    /// gathers for, with the description's credentials, gets the default candidate in its `m=`, `c=` and `a=rtcp`
    /// lines, and the section that carries the transport's attributes gets the candidates of the transport's latest
    /// gathering phase and, once it finished, `a=end-of-candidates`}
    ///
    /// A section whose transport gathers for other credentials, as after an ICE restart, keeps the placeholder
    /// address `0.0.0.0` and port 9 and gets no candidate, as does a section of a transport not gathering yet.
    ///
    /// @implNote This implementation lists every candidate of the latest gathering phase also after nomination, as
    /// RFC 9429 sections 5.2.2 and 5.3.2 require of a JSEP implementation, rather than the nominated one alone that
    /// RFC 8839 section 4.4.1.2.2 asks of other ICE agents; the `m=` and `c=` lines carry the selected pair's local
    /// candidate, as both require.
    /// @param transportOf the transport each identification tag runs on
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    private SessionDescription withGathered(SessionDescription description, Map<String, String> transportOf) {
        if (gathering.isEmpty()) {
            return description;
        }
        var ufrags = usernameFragments(description);
        var sharing = sharingSections(description, transportOf);
        var sections = new ArrayList<MediaDescription>();
        var written = new HashSet<String>();
        var defaults = new HashMap<String, Optional<IceCandidate>>();
        var changed = false;
        for (var section : description.media()) {
            var mid = section.mid().orElse(null);
            var transport = mid == null ? null : transportOf.get(mid);
            var credentials = transport == null ? null : gathering.get(transport);
            if (section.port() == 0 || credentials == null || !ofGatheringGeneration(mid, ufrags.get(mid),
                    transport, credentials)) {
                sections.add(section);
                continue;
            }
            var updated = section;
            var endpoint = defaults.computeIfAbsent(transport, this::defaultCandidate);
            if (endpoint.isPresent()) {
                var address = endpoint.get().address();
                var connectionAddress = (address.indexOf(':') >= 0 ? "IN IP6 " : "IN IP4 ") + address;
                var lines = new ArrayList<SdpLine>();
                for (var line : updated.lines()) {
                    if (line.type() == 'c') {
                        lines.add(new SdpLine('c', connectionAddress));
                    } else if (line.isAttribute("rtcp")) {
                        lines.add(new SdpAttribute.Rtcp(endpoint.get().port(), Optional.of(connectionAddress))
                                .toLine());
                    } else {
                        lines.add(line);
                    }
                }
                updated = updated.withPort(endpoint.get().port()).withLines(lines);
            }
            // the candidates go on the tagged section of a BUNDLE group, which need not be the section the transport
            // was created for, or on the section that runs its own transport
            if (section.hasAttribute("ice-ufrag") && (mid == null || !sharing.contains(mid))
                    && written.add(transport)) {
                var lines = new ArrayList<>(updated.lines());
                var present = new HashSet<>(section.attributes("candidate"));
                for (var candidate : localCandidates.getOrDefault(transport, List.of())) {
                    if (present.add(candidate)) {
                        lines.add(SdpLine.attribute("candidate", candidate));
                    }
                }
                if (localComplete.contains(transport) && !section.hasAttribute("end-of-candidates")) {
                    lines.add(SdpLine.flag("end-of-candidates"));
                }
                updated = updated.withLines(lines);
            }
            changed |= updated != section;
            sections.add(updated);
        }
        return changed ? description.withMedia(sections) : description;
    }

    /// {@return whether the section `mid`, whose ICE username fragment is `ufrag`, belongs to the generation its
    /// transport `transport` gathers for with `credentials`: it carries the transport's credentials, or those of its own transport
    /// in the same generation, as the section of an initial offer that BUNDLE has since moved onto the tagged
    /// section's transport}
    private boolean ofGatheringGeneration(String mid, String ufrag, String transport,
                                          Negotiated.IceCredentials credentials) {
        if (credentials.usernameFragment().equals(ufrag)) {
            return true;
        }
        return localIce != null && credentials.equals(localCredentials(transport))
                && localCredentials(mid).usernameFragment().equals(ufrag);
    }

    /// {@return whether `section` runs a transport of its own or is the tagged section of its BUNDLE group, the
    /// section whose candidates the peer reads for the group}
    ///
    /// A section of a group that is only proposed, as in an initial offer, runs a transport of its own until the
    /// answer accepts the group, so it carries its own candidates: a peer that refuses BUNDLE reads each section's
    /// default destination among that section's candidates (RFC 8839 section 3.2.1, RFC 9429 section 5.2.1, RFC
    /// 9143 section 7.2).
    ///
    /// @param transportOf the transport each identification tag runs on
    private static boolean isTransportOwner(SessionDescription description, MediaDescription section,
                                            Map<String, String> transportOf) {
        return section.mid().filter(sharingSections(description, transportOf)::contains).isEmpty();
    }

    /// {@return the identification tags of the sections that do not own their transport: a section of a BUNDLE group
    /// other than the group's tagged section, running on the tagged section's transport (the first group naming a
    /// section decides); every other section owns its transport, as [#isTransportOwner] states}
    ///
    /// The groups are read once and each group's tag is found once, so a description of many bundled sections is
    /// read in linear time.
    ///
    /// @param transportOf the transport each identification tag runs on
    private static Set<String> sharingSections(SessionDescription description, Map<String, String> transportOf) {
        var result = new HashSet<String>();
        var decided = new HashSet<String>();
        for (var group : description.bundleGroups()) {
            var tag = bundleTag(description, group);
            for (var mid : group.mids()) {
                if (!decided.add(mid) || tag.isEmpty() || tag.get().equals(mid)) {
                    continue;
                }
                var own = transportOf.get(mid);
                if (own != null && own.equals(transportOf.get(tag.get()))) {
                    result.add(mid);
                }
            }
        }
        return result;
    }

    /// {@return the ICE username fragment each section of a description runs with, its own or that of the tagged
    /// section of its BUNDLE group, by identification tag}
    ///
    /// The tag of each group is found once, so a description of many bundled sections is read in linear time.
    private static Map<String, String> usernameFragments(SessionDescription description) {
        var own = new HashMap<String, String>();
        for (var section : description.media()) {
            section.mid().ifPresent(mid -> description.attribute(section, SdpAttribute.IceUfrag.class)
                    .ifPresent(ufrag -> own.put(mid, ufrag.ufrag())));
        }
        var result = new HashMap<>(own);
        for (var group : description.bundleGroups()) {
            var tagged = bundleTag(description, group).map(own::get);
            if (tagged.isPresent()) {
                group.mids().forEach(mid -> result.putIfAbsent(mid, tagged.get()));
            }
        }
        return result;
    }

    /// {@return the default candidate of a transport: the local candidate of the pair its ICE agent selected, else
    /// the gathered one most likely to reach a peer that does not run ICE, a relayed candidate before a
    /// server-reflexive one before a host one; an empty optional while it has none}
    ///
    /// Only a UDP candidate of the RTP component with an IP address is a default candidate: the `m=` line keeps its
    /// UDP profile, and an mDNS name cannot fill a `c=` line.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    private Optional<IceCandidate> defaultCandidate(String transport) {
        var selected = connection.backend().selectedLocalCandidate(transport).filter(JsepEngine::canBeDefault);
        if (selected.isPresent()) {
            return selected;
        }
        IceCandidate best = null;
        for (var text : localCandidates.getOrDefault(transport, List.of())) {
            IceCandidate candidate;
            try {
                candidate = IceCandidate.parse(text);
            } catch (IllegalArgumentException exception) {
                continue;
            }
            if (canBeDefault(candidate) && (best == null || defaultRank(candidate) < defaultRank(best))) {
                best = candidate;
            }
        }
        return Optional.ofNullable(best);
    }

    /// {@return whether a candidate can fill the `m=` and `c=` lines: UDP, the RTP component and an IP address}
    private static boolean canBeDefault(IceCandidate candidate) {
        return candidate.protocol() == IceProtocol.UDP && candidate.component() == 1
                && candidate.socketAddress().isPresent();
    }

    /// {@return the rank of a candidate type as a default candidate, lower first}
    private static int defaultRank(IceCandidate candidate) {
        return switch (candidate.type()) {
            case RELAY -> 0;
            case SERVER_REFLEXIVE -> 1;
            case PEER_REFLEXIVE -> 2;
            case HOST -> 3;
        };
    }


    /// Writes an offer from the transceivers, the data channel request and the negotiated state.
    ///
    /// @throws InvalidStateException if the signaling state is neither `STABLE` nor `HAVE_LOCAL_OFFER`
    JsepDescription createOffer(OfferOptions options) {
        if (state != SignalingState.STABLE && state != SignalingState.HAVE_LOCAL_OFFER) {
            throw new InvalidStateException("cannot create an offer in state " + state);
        }
        var restart = options.iceRestart() || iceRestartRequested;
        var ice = iceForNext(restart);
        var pins = restart ? Map.<String, Negotiated.IceCredentials>of() : pinnedIce;
        var slots = planOffer();
        var assignments = new HashMap<String, RtpTransceiver>();
        for (var slot : slots) {
            if (slot.transceiver() != null && slot.transceiver().mid == null) {
                assignments.put(slot.mid(), slot.transceiver());
            }
        }
        var negotiatedBundle = negotiatedBundle();
        var offeredMids = slots.stream().filter(slot -> !slot.rejected()).map(Slot::mid).toList();
        // RFC 9143 section 7.5: a subsequent offer keeps one section of the negotiated group as the tagged one, the
        // first identification tag of the group, and only that section carries the group's transport attributes
        var negotiatedTag = negotiatedBundle.stream().filter(offeredMids::contains).findFirst().orElse(null);
        // RFC 8843 section 7.3.3: a section added to the negotiated group uses the BUNDLE address or is bundle-only,
        // and only one that becomes the tagged section may carry an address of its own; a new or recycled section
        // in front of the negotiated tag takes the tag over, on the BUNDLE address, because Chrome refuses an offer
        // whose group is tagged on a section behind an added one
        var tag = negotiatedTag == null ? null : slots.stream()
                .filter(slot -> !slot.rejected() && (negotiatedBundle.contains(slot.mid()) || isAdded(slot.mid())))
                .map(Slot::mid).findFirst().orElse(negotiatedTag);
        var groupMids = new ArrayList<String>();
        if (tag != null) {
            groupMids.add(tag);
        }
        offeredMids.stream().filter(mid -> !mid.equals(tag)).forEach(groupMids::add);
        var answeredSections = answeredSections();
        var sections = new ArrayList<MediaDescription>();
        var firstOfKind = new HashSet<String>();
        var extensionIds = new OfferExtensionIds();
        // each section is written with the credentials of the transport it most likely runs on, the one
        // proposeLocalTransports names in the common cases, so withTransportCredentials rewrites none of them
        var drawn = new HashMap<String, Negotiated.IceCredentials>(pins);
        var bundleTransport = negotiatedBundle.isEmpty() ? null
                : Optional.ofNullable(localTransportOf.get(negotiatedBundle.getFirst()))
                .orElse(negotiatedBundle.getFirst());
        String firstMid = null;
        for (var slot : slots) {
            if (slot.rejected()) {
                sections.add(rejectedSection(slot));
                continue;
            }
            var bundleOnly = isBundleOnly(slot, negotiatedBundle, tag != null ? tag : firstMid, firstOfKind);
            if (firstMid == null) {
                firstMid = slot.mid();
            }
            firstOfKind.add(slot.kind());
            var port = bundleOnly ? 0 : 9;
            var bundled = negotiatedBundle.contains(slot.mid()) || tag != null && !bundleOnly && isAdded(slot.mid());
            // a bundled or bundle-only section repeats its group's transport attributes (see the class note on RFC
            // 9143 section 7.1.3); every other section runs its own transport if the answer refuses BUNDLE, so it
            // gets its own a=tls-id (RFC 8842 section 4)
            var likely = bundled && bundleTransport != null ? bundleTransport : bundleOnly ? firstMid : slot.mid();
            var transport = new SectionTransport(drawn.computeIfAbsent(likely, id -> transportCredentials(ice, id)),
                    SetupRole.ACTPASS,
                    localTlsId(bundled ? negotiatedTag : bundleOnly ? firstMid : slot.mid(), false));
            var answered = slot.previous() != null ? Optional.ofNullable(answeredSections.get(slot.mid()))
                    : Optional.<Answered>empty();
            if (slot.data()) {
                sections.add(dataSection(slot.mid(), port, SCTP_PROTOCOL, bundleOnly, transport));
            } else {
                var ownsTransport = !bundleOnly && (!bundled || slot.mid().equals(tag));
                sections.add(offerMediaSection(slot.transceiver(), slot.mid(), port, bundleOnly, transport,
                        ownsTransport, answered, extensionIds));
            }
        }
        var description = new SessionDescription(sessionLines(groupMids, true), sections);
        var transportOf = proposeLocalTransports(description);
        var text = finish(withGathered(withTransportCredentials(description, transportOf, ice, drawn), transportOf));
        lastCreatedOffer = text;
        lastCreatedOfferIce = ice;
        lastCreatedOfferPins = pins;
        lastOfferAssignments = Map.copyOf(assignments);
        return JsepDescription.offer(text);
    }

    /// Lays out the sections of the next offer: the existing ones in place, then new transceivers in recycled or
    /// appended sections, then the data section.
    private List<Slot> planOffer() {
        var base = pendingLocal != null ? pendingLocal : currentLocal;
        var slots = new ArrayList<Slot>();
        var usedMids = usedMids();
        var hasData = false;
        if (base != null) {
            for (var section : base.sdp().media()) {
                var mid = section.mid().orElse(null);
                if (section.media().equals("application")) {
                    var alive = dataRequested || !section.isRejected();
                    slots.add(new Slot("application", null, mid, !alive || mid == null, true, section));
                    hasData |= alive && mid != null;
                    continue;
                }
                var transceiver = mid == null ? null : transceiverByMid(mid);
                if (transceiver != null && !transceiver.stopped) {
                    slots.add(new Slot(section.media(), transceiver, mid, transceiver.stopping, false, section));
                } else {
                    slots.add(new Slot(section.media(), null, mid, true, false, section));
                }
            }
        }
        for (var transceiver : connection.transceiverList()) {
            if (transceiver.mid != null || transceiver.stopped || transceiver.stopping) {
                continue;
            }
            var mid = nextMid(usedMids);
            var slot = new Slot(kindName(transceiver.kind()), transceiver, mid, false, false, null);
            var recycled = recyclableIndex(slots);
            if (recycled >= 0) {
                slots.set(recycled, slot);
            } else {
                slots.add(slot);
            }
        }
        if (dataRequested && !hasData) {
            var mid = dataMid != null && !usedMidsExcludingData().contains(dataMid) ? dataMid : nextMid(usedMids);
            var slot = new Slot("application", null, mid, false, true, null);
            var recycled = recyclableIndex(slots);
            if (recycled >= 0) {
                slots.set(recycled, slot);
            } else {
                slots.add(slot);
            }
        }
        return slots;
    }

    /// {@return the index of the first dead section either current description rejected, or `-1`}
    private int recyclableIndex(List<Slot> slots) {
        for (var index = 0; index < slots.size(); index++) {
            var slot = slots.get(index);
            if (slot.rejected() && slot.transceiver() == null && slot.previous() != null && rejectedInCurrent(index)) {
                return index;
            }
        }
        return -1;
    }

    /// {@return whether the section at `index` has a zero port in the current local or the current remote
    /// description}
    ///
    /// A section an answer rejected has a zero port only in the answerer's description, and RFC 9429 section 5.2.2
    /// recycles it all the same.
    private boolean rejectedInCurrent(int index) {
        return rejectedIn(currentLocal, index) || rejectedIn(currentRemote, index);
    }

    /// {@return whether `description` holds a rejected section at `index`; `false` when it is `null`}
    private static boolean rejectedIn(Description description, int index) {
        if (description == null) {
            return false;
        }
        var media = description.sdp().media();
        return index < media.size() && media.get(index).isRejected();
    }

    /// {@return whether a section of the next offer is offered `bundle-only`}
    ///
    /// @param tagged the tagged section of the offered group: the one taking over the negotiated tag, or else the
    ///               first section offered before this one; `null` when there is none, so this section is the tagged
    ///               one
    private boolean isBundleOnly(Slot slot, List<String> negotiatedBundle, String tagged, Set<String> firstOfKind) {
        if (negotiatedBundle.contains(slot.mid()) || tagged == null || tagged.equals(slot.mid())) {
            return false;
        }
        return switch (connection.configuration().bundlePolicy()) {
            case MAX_BUNDLE -> true;
            case BALANCED -> firstOfKind.contains(slot.kind()) || !negotiatedBundle.isEmpty();
            case MAX_COMPAT -> false;
        };
    }

    /// Writes the media section of a transceiver in an offer.
    ///
    /// A section kept from the most recent answer writes `a=rtcp` only when that answer did not multiplex RTCP,
    /// leaves `a=rtcp-mux-only` out, and writes `a=rtcp-rsize` only when that answer did (RFC 9429 section 5.2.2).
    ///
    /// @param ownsTransport whether the section may run its transport alone, the tagged section of the negotiated
    ///                      BUNDLE group or one outside it, and so may need `a=rtcp`
    /// @param answered      the section of the most recent answer, or an empty optional for a new or recycled section
    private MediaDescription offerMediaSection(RtpTransceiver transceiver, String mid, int port, boolean bundleOnly,
                                               SectionTransport transport, boolean ownsTransport,
                                               Optional<Answered> answered,
                                               OfferExtensionIds extensionIds) {
        var codecs = offerCodecs(transceiver, mid, answered);
        var builder = new SectionBuilder(kindName(transceiver.kind()), port, RTP_PROTOCOL);
        formats(builder, codecs);
        builder.line(new SdpLine('c', "IN IP4 0.0.0.0"));
        receiveBitrateLine(builder, transceiver);
        if (ownsTransport && !answered.map(section -> section.has("rtcp-mux")).orElse(false)) {
            builder.attribute(new SdpAttribute.Rtcp(9, Optional.of("IN IP4 0.0.0.0")));
        }
        transportAttributes(builder, transport);
        builder.attribute(new SdpAttribute.Mid(mid));
        if (bundleOnly) {
            builder.attribute(new SdpAttribute.BundleOnly());
        }
        for (var extension : offerExtensions(transceiver)) {
            var direction = extension.direction() == TransceiverDirection.SENDRECV ? Optional.<MediaDirection>empty()
                    : Optional.of(toSdp(extension.direction()));
            builder.attribute(new SdpAttribute.Extmap(extensionIds.idOf(mid, extension.uri()), direction,
                    extension.uri(), Optional.empty()));
        }
        var direction = transceiver.direction;
        builder.attribute(new SdpAttribute.Direction(toSdp(direction)));
        var sender = transceiver.sender();
        if (direction.sends()) {
            msidLines(builder, sender);
        }
        builder.attribute(new SdpAttribute.RtcpMux());
        if (answered.isEmpty()) {
            // RFC 8858 section 4: the only policy Parley has, require, refuses an answer without RTCP multiplexing.
            builder.attribute(new SdpAttribute.RtcpMuxOnly());
        }
        if (answered.map(section -> section.has("rtcp-rsize")).orElse(true)) {
            builder.attribute(new SdpAttribute.RtcpRsize());
        }
        builder.attribute(new SdpAttribute.Cryptex());
        builder.attribute(new SdpAttribute.RtcpFb(OptionalInt.empty(), CodecCatalog.CCFB.type(),
                CodecCatalog.CCFB.parameter()));
        codecLines(builder, codecs);
        List<List<SdpAttribute.Simulcast.Stream>> sentStreams = List.of();
        if (direction.sends()) {
            var layers = sender.layers();
            if (layers.size() > 1) {
                for (var layer : layers) {
                    builder.attribute(new SdpAttribute.Rid(layer.rid().orElseThrow(), SdpAttribute.Rid.Direction.SEND,
                            List.of(), Map.of()));
                }
                sentStreams = SdpAttribute.Simulcast.sending(layers.stream()
                        .map(layer -> layer.rid().orElseThrow()).toList()).send();
            } else {
                ssrcLines(builder, sender, layers.getFirst(), hasRtx(codecs), hasFlexfec(codecs));
            }
        }
        var received = keptReceiveLayers(builder, transceiver, codecs, answered, sentStreams);
        if (!sentStreams.isEmpty() || !received.isEmpty()) {
            // RFC 8853 section 5.1: one a=simulcast per media description, carrying both directions.
            builder.attribute(new SdpAttribute.Simulcast(sentStreams, received));
        }
        return builder.build();
    }

    /// Writes the `a=rid recv` lines of the simulcast layers a section of a subsequent offer keeps receiving.
    ///
    /// RFC 9429 section 3.7 has established simulcast continue through a subsequent offer, so a section whose
    /// current negotiation receives simulcast offers those layers again, each with the restrictions and the payload
    /// types still offered that the most recent answer gave it; without them the peer would answer with one stream.
    /// A layer whose payload types are all gone, or whose RTP stream id the section now sends, is left out, and
    /// nothing is kept once the transceiver no longer receives or its track delivers frames instead of raw packets.
    ///
    /// @param answered the section of the most recent answer, or an empty optional for a new or recycled section
    /// @param sent     the simulcast streams the section sends, whose RTP stream ids a received layer cannot reuse
    /// @return the simulcast streams the section receives, empty when it receives one stream
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    private static List<List<SdpAttribute.Simulcast.Stream>> keptReceiveLayers(
            SectionBuilder builder, RtpTransceiver transceiver, List<Negotiated.CodecEntry> codecs,
            Optional<Answered> answered, List<List<SdpAttribute.Simulcast.Stream>> sent) {
        var negotiated = transceiver.negotiated;
        if (answered.isEmpty() || negotiated == null || !transceiver.direction.receives()
                || transceiver.receiver().track().mode() != RemoteTrackMode.RAW_PACKETS) {
            return List.of();
        }
        var answeredRids = new HashMap<String, SdpAttribute.Rid>();
        for (var rid : answered.get().section().attributes(SdpAttribute.Rid.class)) {
            answeredRids.putIfAbsent(rid.id(), rid);
        }
        var offeredTypes = new HashSet<Integer>();
        codecs.forEach(entry -> offeredTypes.add(entry.payloadType()));
        var result = new ArrayList<List<SdpAttribute.Simulcast.Stream>>();
        for (var layer : negotiated.receiveLayers()) {
            if (layer.rid().isEmpty()) {
                continue;
            }
            var id = layer.rid().get();
            if (sent.stream().anyMatch(stream -> stream.getFirst().rid().equals(id))) {
                continue;
            }
            var line = answeredRids.get(id);
            var payloadTypes = line == null ? List.<Integer>of()
                    : line.payloadTypes().stream().filter(offeredTypes::contains).toList();
            if (line != null && !line.payloadTypes().isEmpty() && payloadTypes.isEmpty()) {
                continue;
            }
            builder.attribute(new SdpAttribute.Rid(id, SdpAttribute.Rid.Direction.RECV, payloadTypes,
                    line == null ? Map.of() : line.restrictions()));
            result.add(List.of(new SdpAttribute.Simulcast.Stream(id, false)));
        }
        return List.copyOf(result);
    }

    /// {@return whether a transceiver's codec preferences put audio RED before Opus}
    ///
    /// A browser sends with the first codec the other side lists, so only an audio RED listed before its Opus asks
    /// the peer to send redundant audio; RED listed after Opus is merely accepted.
    private static boolean prefersRed(RtpTransceiver transceiver) {
        if (transceiver.kind() != MediaKind.AUDIO) {
            return false;
        }
        for (var codec : transceiver.codecPreferences) {
            var subtype = CodecCatalog.subtype(codec);
            if (subtype.equals(CodecCatalog.RED)) {
                return true;
            }
            if (subtype.equals("opus")) {
                return false;
            }
        }
        return false;
    }

    /// {@return the codecs a transceiver offers, with their payload types: media codecs with their RTX, then RED,
    /// FEC and telephone-event; an audio RED the preferences put before Opus comes right before it instead}
    ///
    /// Without codec preferences, a section kept from the most recent answer lists the formats that answer lists in
    /// its order, then the others (RFC 9429 section 5.2.2). Such a section keeps the payload type that answer gives
    /// each configuration, since the mapping of a media stream never changes during the session (RFC 3264 section
    /// 8.3.2).
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
    private List<Negotiated.CodecEntry> offerCodecs(RtpTransceiver transceiver, String mid,
                                                    Optional<Answered> answered) {
        var negotiated = answered.map(section -> sectionPayloadTypes(section.section())).orElse(Map.of());
        var described = streamPayloadTypes(mid);
        var available = transceiver.codecPreferences.isEmpty()
                ? CodecCatalog.ofKind(connection.configuration().codecs(), transceiver.kind())
                : transceiver.codecPreferences;
        var rtx = available.stream().filter(codec -> CodecCatalog.subtype(codec).equals(CodecCatalog.RTX)).findFirst();
        var result = new ArrayList<Negotiated.CodecEntry>();
        Negotiated.CodecEntry opus = null;
        for (var codec : available) {
            if (CodecCatalog.isAuxiliary(codec)) {
                continue;
            }
            var pt = offerPayloadType(CodecCatalog.key(codec), codec, negotiated, described);
            var rtxPt = rtx.isPresent() && transceiver.kind() == MediaKind.VIDEO
                    && !CodecCatalog.subtype(codec).equals(CodecCatalog.TELEPHONE_EVENT)
                    ? OptionalInt.of(offerPayloadType("rtx:" + CodecCatalog.key(codec), rtx.get(), negotiated,
                    described))
                    : OptionalInt.empty();
            var entry = new Negotiated.CodecEntry(pt, codec, CodecCatalog.feedback(codec), rtxPt);
            result.add(entry);
            if (CodecCatalog.subtype(codec).equals("opus") && opus == null) {
                opus = entry;
                var red = available.stream().filter(candidate -> CodecCatalog.subtype(candidate)
                        .equals(CodecCatalog.RED)).findFirst();
                if (red.isPresent()) {
                    var redCodec = withParameters(red.get(), Map.of(pt + "/" + pt, ""));
                    var redPt = offerPayloadType(CodecCatalog.key(red.get()), red.get(), negotiated, described);
                    var redEntry = new Negotiated.CodecEntry(redPt, redCodec, List.of(), OptionalInt.empty());
                    if (prefersRed(transceiver)) {
                        result.add(result.size() - 1, redEntry);
                    } else {
                        result.add(redEntry);
                    }
                }
            }
        }
        if (transceiver.kind() == MediaKind.VIDEO) {
            for (var codec : available) {
                var subtype = CodecCatalog.subtype(codec);
                if (subtype.equals(CodecCatalog.RED) || subtype.equals(CodecCatalog.ULPFEC)
                        || CodecCatalog.isFlexfec(subtype)) {
                    var rtxPt = rtx.isPresent() && subtype.equals(CodecCatalog.RED)
                            ? OptionalInt.of(offerPayloadType("rtx:" + CodecCatalog.key(codec), rtx.get(),
                            negotiated, described))
                            : OptionalInt.empty();
                    result.add(new Negotiated.CodecEntry(offerPayloadType(CodecCatalog.key(codec), codec, negotiated,
                            described), codec, List.of(), rtxPt));
                }
            }
        }
        if (transceiver.codecPreferences.isEmpty() && answered.isPresent()) {
            var order = answered.get().section().formats();
            // a stable sort, so the formats the answer lacks keep their order after those it lists
            result.sort(java.util.Comparator.comparingInt(entry -> {
                var index = order.indexOf(Integer.toString(entry.payloadType()));
                return index < 0 ? Integer.MAX_VALUE : index;
            }));
        }
        return result;
    }

    /// {@return the header extensions a transceiver offers, with their directions: those of
    /// [RtpTransceiver#headerExtensionsToNegotiate()] that are not `STOPPED`}
    private static List<RtpHeaderExtensionCapability> offerExtensions(RtpTransceiver transceiver) {
        return transceiver.headerExtensions.stream()
                .filter(extension -> extension.direction() != TransceiverDirection.STOPPED).toList();
    }

    /// Appends the `b=TIAS` line of a transceiver's receive bitrate cap, when it has one.
    private static void receiveBitrateLine(SectionBuilder builder, RtpTransceiver transceiver) {
        transceiver.receiveBitrateCap.ifPresent(cap -> builder.line(new Bandwidth(Bandwidth.TIAS, cap).toLine()));
    }


    /// Writes an answer to the pending remote offer.
    ///
    /// The section of a stopping transceiver that is not stopped yet is answered `a=inactive` and stays in the
    /// BUNDLE group, as webrtc-pc `stop()` keeps such a transceiver from affecting the answer: the answerer cannot
    /// reject the offerer-tagged section (RFC 9143 section 7.3.3), and the next local offer rejects it. When the
    /// offerer-tagged section cannot be accepted at all (no codec in common, no transceiver), every section of its
    /// BUNDLE group is rejected with it, and the answer tags no other section: the offerer gathered the group's
    /// candidates for the tagged section alone, and a bundle-only section has no transport of its own (RFC 9143
    /// sections 7.3.1 and 7.3.3). Only the first offered BUNDLE group is answered: the sections of any other group
    /// are answered outside a group, each on a transport of its own, except its `bundle-only` sections, which cannot
    /// leave their group and are rejected (RFC 9143 section 7.3.2).
    ///
    /// @throws InvalidStateException if the signaling state is neither `HAVE_REMOTE_OFFER` nor
    ///                               `HAVE_LOCAL_PRANSWER`
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    JsepDescription createAnswer() {
        if (state != SignalingState.HAVE_REMOTE_OFFER && state != SignalingState.HAVE_LOCAL_PRANSWER) {
            throw new InvalidStateException("cannot create an answer in state " + state);
        }
        var offer = pendingRemote.sdp();
        var index = BundleIndex.of(offer);
        return ScopedValue.where(BUNDLE_INDEX, index).call(() -> answer(offer, index));
    }

    /// {@return an answer to `offer`, whose BUNDLE groups and transport sections `index` holds}
    private JsepDescription answer(SessionDescription offer, BundleIndex index) {
        var restarting = remoteIceRestarts(offer);
        var ice = iceForNext(restarting == null);
        var pins = restarting == null ? Map.<String, Negotiated.IceCredentials>of() : pinsRestarting(restarting);
        var offeredBundle = index.groups().stream().findFirst();
        var offeredGroup = offeredBundle.map(SdpAttribute.Group::mids).orElse(List.of());
        var offeredTag = offeredBundle.flatMap(index::tagSection);
        var sections = new ArrayList<MediaDescription>();
        var accepted = new LinkedHashSet<String>();
        var bundled = new HashSet<>(offeredGroup);
        var transports = 0;
        var answerIds = new AnswerExtensionIds(offer);
        var answeredData = answeredDataMid(offer).orElse(null);
        // each section is written with the credentials of the transport it most likely runs on: its own, or for the
        // BUNDLE group the one bundleTransport picks when every offered section of the group is accepted, so
        // withTransportCredentials rewrites none of them in the common case
        var drawn = new HashMap<String, Negotiated.IceCredentials>(pins);
        var likelyGroupTransport = offeredTag.flatMap(MediaDescription::mid).map(tag -> {
            var group = new ArrayList<String>();
            group.add(tag);
            offeredGroup.stream().filter(mid -> !mid.equals(tag)).forEach(group::add);
            return bundleTransport(offer, group, tag);
        }).orElse(null);
        String firstMid = null;
        var firstOfType = new HashMap<String, String>();
        for (var remote : offer.media()) {
            var mid = remote.mid().orElse(null);
            if (!remote.isRejected() && mid != null) {
                if (firstMid == null) {
                    firstMid = mid;
                }
                firstOfType.putIfAbsent(remote.media(), mid);
            }
        }
        for (var remote : offer.media()) {
            var mid = remote.mid().orElse(null);
            if (remote.isRejected() || mid == null || !isSupported(offer, remote)
                    || remote.media().equals("application") && !mid.equals(answeredData)
                    || refusedByBundlePolicy(mid, firstMid, firstOfType.get(remote.media()), index)) {
                sections.add(rejectAnswer(remote));
                continue;
            }
            // RFC 9143 section 7.3.2: a bundle-only section (port zero, not rejected) of a group the answer leaves
            // out cannot be moved out of it, and the offerer has no transport for it
            if (!bundled.contains(mid) && remote.port() == 0) {
                sections.add(rejectAnswer(remote));
                continue;
            }
            // Each accepted section outside the BUNDLE group opens a transport of its own; past the bound the
            // offer is answered as if this side could not accept the section
            if (!bundled.contains(mid) && transports >= MAX_TRANSPORTS) {
                sections.add(rejectAnswer(remote));
                continue;
            }
            var setup = answerSetup(offer, bundled.contains(mid) ? offeredTag.orElse(remote) : remote);
            var likely = bundled.contains(mid) && likelyGroupTransport != null ? likelyGroupTransport : mid;
            var transport = new SectionTransport(drawn.computeIfAbsent(likely, id -> transportCredentials(ice, id)),
                    setup, localTlsId(mid, remoteRestartsDtls(offer, remote)));
            MediaDescription answer;
            if (remote.media().equals("application")) {
                answer = dataSection(mid, 9, remote.protocol(), false, transport);
            } else {
                // A stopping transceiver that is not stopped yet is answered inactive (see createAnswer)
                var transceiver = transceiverByMid(mid);
                answer = transceiver == null || transceiver.stopped
                        ? null : answerMediaSection(transceiver, offer, remote, transport, answerIds);
            }
            if (answer == null) {
                sections.add(rejectAnswer(remote));
            } else {
                // RFC 8842 section 5.3: an answer to an offer without a=tls-id carries none; the value stays the
                // transport's own, which negotiate() keeps without the line
                var offered = bundled.contains(mid) ? offeredTag.orElse(remote) : remote;
                if (offer.attribute(transportSection(offer, offered), SdpAttribute.TlsId.class).isEmpty()) {
                    answer = answer.withoutAttributes("tls-id");
                }
                sections.add(answer);
                if (bundled.contains(mid)) {
                    if (accepted.isEmpty()) {
                        transports++;
                    }
                    accepted.add(mid);
                } else {
                    transports++;
                }
            }
        }
        var offeredTagMid = offeredTag.flatMap(MediaDescription::mid).orElse(null);
        if (!accepted.isEmpty() && (offeredTagMid == null || !accepted.contains(offeredTagMid))) {
            // RFC 9143 sections 7.3.1 and 7.3.3: the answerer can reject the offerer-tagged section only with every
            // other section of its group, and cannot tag another one instead, since the offerer gathered the group's
            // candidates on the tagged section's transport alone
            for (var position = 0; position < sections.size(); position++) {
                var mid = sections.get(position).mid().orElse(null);
                if (mid != null && accepted.contains(mid)) {
                    sections.set(position, rejectAnswer(offer.media().get(position)));
                }
            }
            accepted.clear();
        }
        var ordered = new ArrayList<String>();
        if (offeredTagMid != null && accepted.contains(offeredTagMid)) {
            // the answerer-tagged section is the offerer-tagged one, first in the group
            ordered.add(offeredTagMid);
            offeredGroup.stream().filter(mid -> accepted.contains(mid) && !mid.equals(offeredTagMid))
                    .forEach(ordered::add);
        }
        var lines = sessionLines(ordered, offer.attribute(SdpAttribute.ExtmapAllowMixed.class).isPresent());
        var groupTransport = ordered.isEmpty() ? null
                : bundleTransport(new SessionDescription(lines, sections), ordered, ordered.getFirst());
        if (!ordered.isEmpty()) {
            // every accepted bundled section repeats the group's TRANSPORT attributes, with the tls-id of the
            // transport the group runs on (see the class note on RFC 9143 section 7.1.3): a section that recycles
            // a rejected slot can take the tag over while the group keeps its transport and DTLS association, whose
            // value RFC 8842 section 5.3 makes the answer repeat, so the value is read through a member that
            // transport carries
            var carrier = ordered.getFirst();
            if (negotiated != null) {
                var carried = negotiated.transports().stream().filter(transport -> transport.id().equals(groupTransport))
                        .findFirst().map(transport -> Set.copyOf(transport.mids())).orElse(Set.of());
                carrier = ordered.stream().filter(carried::contains).findFirst().orElse(carrier);
            }
            var tagTlsId = localTlsId(carrier, false);
            var members = new HashSet<>(ordered);
            sections.replaceAll(section -> section.mid().filter(members::contains).isEmpty() ? section
                    : withTlsId(section, tagTlsId));
        }
        var answer = new SessionDescription(lines, sections);
        var transportOf = new HashMap<String, String>();
        var group = new HashSet<>(ordered);
        for (var section : answer.media()) {
            if (section.isRejected() || section.mid().isEmpty()) {
                continue;
            }
            var mid = section.mid().get();
            transportOf.put(mid, group.contains(mid) ? groupTransport : mid);
        }
        // RFC 9429 section 5.3.1: an answer section carries a=mid only when the offered one does, so the tags given
        // to a remote offer without them stay internal
        var text = finish(withoutMids(withGathered(withTransportCredentials(answer, transportOf, ice, drawn),
                transportOf), pendingRemote.unwrittenMids()));
        lastCreatedAnswer = text;
        lastCreatedAnswerIce = ice;
        lastCreatedAnswerPins = pins;
        return JsepDescription.answer(text);
    }

    /// {@return whether the bundle policy makes an answer reject the offered section `mid`}
    ///
    /// Under `max-bundle` only the first section and those in its BUNDLE group are accepted, under `balanced` only
    /// the first section of each media type and those in its group (RFC 9429 section 5.3.1), so an offer from a peer
    /// that does not negotiate BUNDLE still runs one transport, or one per media type.
    ///
    /// @param first       the identification tag of the first section the offer does not reject
    /// @param firstOfType the identification tag of the first section of the same media type the offer does not
    ///                    reject
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    private boolean refusedByBundlePolicy(String mid, String first, String firstOfType, BundleIndex index) {
        return switch (connection.configuration().bundlePolicy()) {
            case MAX_BUNDLE -> !sharesTransport(mid, first, index);
            case BALANCED -> !sharesTransport(mid, firstOfType, index);
            case MAX_COMPAT -> false;
        };
    }

    /// {@return whether the offered section `mid` is the section `anchor` or in the BUNDLE group that carries it}
    private static boolean sharesTransport(String mid, String anchor, BundleIndex index) {
        if (mid.equals(anchor)) {
            return true;
        }
        var group = index.carriers().get(mid);
        return group != null && group.equals(index.carriers().get(anchor));
    }

    /// {@return the identification tag of the data section an answer to `offer` accepts: the first supported
    /// `m=application` section the offer does not reject, or an empty optional when there is none}
    ///
    /// A connection runs one SCTP association, so an answer accepts one data section and rejects the others.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private static Optional<String> answeredDataMid(SessionDescription offer) {
        for (var section : offer.media()) {
            if (section.media().equals("application") && !section.isRejected() && section.mid().isPresent()
                    && isSupported(offer, section)) {
                return section.mid();
            }
        }
        return Optional.empty();
    }

    /// {@return the setup role an answer gives the transport `section` carries: the complement of an offered
    /// `active` or `passive`, and for `actpass` the role that transport's DTLS association established, else
    /// `active`}
    ///
    /// Each transport is a DTLS association of its own, so each answers its own offered role: unbundled sections
    /// may offer different ones. An offer that names a role fixes the answer's (the answer to `active` is `passive`
    /// and the reverse), even when it swaps the established roles: such an offer starts a new association, which
    /// keeps the old role only when the offerer leaves the choice to the answerer.
    ///
    /// @param section the section that carries the transport: the tagged section of the offered BUNDLE group for a
    ///                bundled section, else the section itself
    /// @spec https://www.rfc-editor.org/rfc/rfc4145.html RFC 4145: TCP-Based Media Transport in the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
    private SetupRole answerSetup(SessionDescription offer, MediaDescription section) {
        var setup = offer.attribute(transportSection(offer, section), SdpAttribute.Setup.class)
                .map(SdpAttribute.Setup::role).orElse(SetupRole.ACTIVE);
        return switch (setup) {
            case ACTIVE -> SetupRole.PASSIVE;
            case PASSIVE -> SetupRole.ACTIVE;
            default -> establishedRole(section.mid().map(mid -> localTransportOf.getOrDefault(mid, mid)).orElse(null))
                    == DtlsRole.SERVER ? SetupRole.PASSIVE : SetupRole.ACTIVE;
        };
    }

    /// {@return the DTLS role the negotiated transport `transportId` runs with, else the connection's first one,
    /// or `null` before any negotiation}
    private DtlsRole establishedRole(String transportId) {
        if (negotiated != null && transportId != null) {
            for (var transport : negotiated.transports()) {
                if (transport.id().equals(transportId)) {
                    return transport.dtlsRole();
                }
            }
        }
        return dtlsRole;
    }

    /// {@return a section whose `a=tls-id` line carries `tlsId`, in place}
    private static MediaDescription withTlsId(MediaDescription section, String tlsId) {
        var line = new SdpAttribute.TlsId(tlsId).toLine();
        return section.withLines(section.lines().stream()
                .map(candidate -> candidate.isAttribute("tls-id") ? line : candidate).toList());
    }

    /// Writes the answer section of a transceiver, or returns `null` to reject the offered section.
    ///
    /// The section multiplexes RTCP, which the only RTCP multiplexing policy requires of the offer, so it carries no
    /// `a=rtcp` (RFC 9429 section 5.3.1). A stopping transceiver, which sends and receives nothing, answers
    /// `a=inactive`.
    private MediaDescription answerMediaSection(RtpTransceiver transceiver, SessionDescription offer,
                                                MediaDescription remote, SectionTransport transport,
                                                AnswerExtensionIds answerIds) {
        var ccfb = hasCongestionControlFeedback(remote);
        var codecs = oneCongestionControl(answerCodecs(transceiver, remote), ccfb);
        if (codecs.stream().noneMatch(entry -> CodecCatalog.carriesMedia(entry.codec()))) {
            return null;
        }
        var mid = remote.mid().orElseThrow();
        var remoteDirection = offer.direction(remote);
        var direction = transceiver.stopping ? TransceiverDirection.INACTIVE
                : TransceiverDirection.of(transceiver.direction.sends() && remoteDirection.receives(),
                transceiver.direction.receives() && remoteDirection.sends());
        var builder = new SectionBuilder(remote.media(), 9, remote.protocol());
        formats(builder, codecs);
        builder.line(new SdpLine('c', "IN IP4 0.0.0.0"));
        receiveBitrateLine(builder, transceiver);
        transportAttributes(builder, transport);
        builder.attribute(new SdpAttribute.Mid(mid));
        var offered = extmaps(offer, remote);
        var validUris = new HashSet<URI>();
        offered.stream().filter(extmap -> isValidExtensionId(extmap.id()))
                .forEach(extmap -> validUris.add(extmap.uri()));
        var answeredExtended = new HashSet<Integer>();
        var answeredUris = new HashSet<URI>();
        for (var extmap : offered) {
            var extended = !isValidExtensionId(extmap.id());
            // Of the alternatives an offer lists at one extended id the answer selects at most one, an extension
            // the section also offers at a valid id is answered at that id, and one offered at two extended ids once
            if (extended && (answeredExtended.contains(extmap.id()) || validUris.contains(extmap.uri())
                    || answeredUris.contains(extmap.uri()))) {
                continue;
            }
            var local = answerExtensionDirection(transceiver, extmap);
            // The transport-wide sequence number serves transport-cc alone, which an answer with ack ccfb drops
            if (local.isEmpty() || ccfb && extmap.uri().equals(CodecCatalog.TRANSPORT_WIDE_CC)) {
                continue;
            }
            var id = extmap.id();
            if (extended) {
                var remapped = answerIds.remap(extmap.uri());
                if (remapped.isEmpty()) {
                    continue;
                }
                answeredExtended.add(extmap.id());
                answeredUris.add(extmap.uri());
                id = remapped.getAsInt();
            }
            adoptExtensionId(extmap.uri(), id);
            var written = local.get() == MediaDirection.SENDRECV ? Optional.<MediaDirection>empty() : local;
            builder.attribute(new SdpAttribute.Extmap(id, written, extmap.uri(), Optional.empty()));
        }
        builder.attribute(new SdpAttribute.Direction(toSdp(direction)));
        var sender = transceiver.sender();
        // RFC 9429 section 5.3.1 has the a=msid lines follow the transceiver's own direction, not the answered one,
        // so a section the offer does not receive still names what this side would send
        if (transceiver.direction.sends() && !transceiver.stopping) {
            msidLines(builder, sender);
        }
        builder.attribute(new SdpAttribute.RtcpMux());
        if (remote.hasAttribute("rtcp-rsize") || transportSection(offer, remote).hasAttribute("rtcp-rsize")) {
            builder.attribute(new SdpAttribute.RtcpRsize());
        }
        if (hasCryptex(offer, remote)) {
            builder.attribute(new SdpAttribute.Cryptex());
        }
        if (ccfb) {
            builder.attribute(new SdpAttribute.RtcpFb(OptionalInt.empty(), CodecCatalog.CCFB.type(),
                    CodecCatalog.CCFB.parameter()));
        }
        codecLines(builder, codecs);
        var remoteSimulcast = simulcast(remote);
        var remoteRids = remote.attributes(SdpAttribute.Rid.class);
        var answeredTypes = new HashSet<Integer>();
        codecs.forEach(entry -> answeredTypes.add(entry.payloadType()));
        List<List<SdpAttribute.Simulcast.Stream>> received = List.of();
        // A jitter-buffered track delivers one stream of frames with nothing to tell layers apart, so it receives
        // one layer: the answer accepts no receive simulcast, and the offerer sends its first encoding alone, as an
        // RFC 8853 sender does when the answer drops a=simulcast. Raw packets carry their rid.
        if (direction.receives() && remoteSimulcast.isPresent() && !remoteSimulcast.get().send().isEmpty()
                && transceiver.receiver().track().mode() == RemoteTrackMode.RAW_PACKETS) {
            var declared = new LinkedHashMap<String, SdpAttribute.Rid>();
            for (var rid : remoteRids) {
                if (rid.direction() != SdpAttribute.Rid.Direction.SEND || declared.containsKey(rid.id())) {
                    continue;
                }
                var payloadTypes = rid.payloadTypes().stream().filter(answeredTypes::contains).toList();
                if (!rid.payloadTypes().isEmpty() && payloadTypes.isEmpty()) {
                    continue;
                }
                declared.put(rid.id(), new SdpAttribute.Rid(rid.id(), SdpAttribute.Rid.Direction.RECV, payloadTypes,
                        rid.restrictions()));
            }
            received = acceptedStreams(remoteSimulcast.get().send(), declared.keySet());
            for (var stream : received) {
                builder.attribute(declared.get(stream.getFirst().rid()));
            }
        }
        List<List<SdpAttribute.Simulcast.Stream>> sentStreams = List.of();
        if (direction.sends()) {
            var layers = sender.layers();
            var offeredReceive = remoteSimulcast.map(SdpAttribute.Simulcast::receive).orElse(List.of());
            if (layers.size() > 1 && !offeredReceive.isEmpty()) {
                var offeredRids = recvRids(remote);
                var mediaCodecs = mediaCodecs(codecs);
                var encodings = new HashMap<String, Encoding>();
                layers.forEach(layer -> encodings.put(layer.rid().orElseThrow(), layer.encoding()));
                // RFC 8853 section 5.3.2: the answer adds no stream and an RTP stream uses one alternative at a time,
                // so each offered stream is sent as its first alternative this sender has and can meet
                var wanted = new HashSet<String>();
                for (var alternatives : offeredReceive) {
                    alternatives.stream().filter(stream -> {
                        var encoding = encodings.get(stream.rid());
                        var offeredRid = offeredRids.get(stream.rid());
                        return encoding != null && !wanted.contains(stream.rid()) && (offeredRid == null
                                || restrictedEncoding(encoding, offeredRid, mediaCodecs).isPresent());
                    }).findFirst().ifPresent(stream -> wanted.add(stream.rid()));
                }
                var sent = new ArrayList<String>();
                for (var layer : layers) {
                    var rid = layer.rid().orElseThrow();
                    if (!wanted.contains(rid)) {
                        continue;
                    }
                    var offeredRid = offeredRids.get(rid);
                    if (offeredRid == null) {
                        builder.attribute(new SdpAttribute.Rid(rid, SdpAttribute.Rid.Direction.SEND, List.of(),
                                Map.of()));
                        sent.add(rid);
                        continue;
                    }
                    // RFC 8851 section 6.3: a recv rid whose restrictions the answerer cannot meet is discarded
                    if (restrictedEncoding(layer.encoding(), offeredRid, mediaCodecs).isEmpty()) {
                        continue;
                    }
                    var payloadTypes = offeredRid.payloadTypes().stream().filter(answeredTypes::contains).toList();
                    builder.attribute(new SdpAttribute.Rid(rid, SdpAttribute.Rid.Direction.SEND, payloadTypes,
                            offeredRid.restrictions()));
                    sent.add(rid);
                }
                sentStreams = sent.stream().map(rid -> List.of(new SdpAttribute.Simulcast.Stream(rid, false)))
                        .toList();
            } else {
                ssrcLines(builder, sender, layers.getFirst(), hasRtx(codecs), hasFlexfec(codecs));
            }
        }
        if (!sentStreams.isEmpty() || !received.isEmpty()) {
            // RFC 8853 section 5.1: one a=simulcast per media description, carrying both directions.
            builder.attribute(new SdpAttribute.Simulcast(sentStreams, received));
        }
        return builder.build();
    }

    /// {@return the simulcast streams an answer accepts of those `offered`: per stream its first alternative whose
    /// RTP stream id is in `declared` and not taken by an earlier stream, at most [#MAX_SIMULCAST_LAYERS] streams}
    ///
    /// Each accepted stream is received as one layer, so alternatives, which RFC 8853 has a sender send one at a
    /// time, are narrowed to the one Parley receives, and the layers a description can make Parley receive stay
    /// bounded. No accepted stream is marked initially paused: RFC 8853 section 5.3.2 forbids that to an answerer
    /// without RTP stream pause and resume, which Parley does not implement.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8853.html RFC 8853: Using Simulcast in Session Description Protocol (SDP) and RTP Sessions
    static List<List<SdpAttribute.Simulcast.Stream>> acceptedStreams(List<List<SdpAttribute.Simulcast.Stream>> offered,
                                                                     Set<String> declared) {
        var result = new ArrayList<List<SdpAttribute.Simulcast.Stream>>();
        var taken = new HashSet<String>();
        for (var alternatives : offered) {
            if (result.size() == MAX_SIMULCAST_LAYERS) {
                break;
            }
            alternatives.stream().filter(stream -> declared.contains(stream.rid()) && taken.add(stream.rid()))
                    .findFirst().ifPresent(stream -> result.add(List.of(new SdpAttribute.Simulcast.Stream(
                            stream.rid(), false))));
        }
        return List.copyOf(result);
    }

    /// {@return the codecs an answer accepts from an offered section, with the offer's payload types and the format
    /// parameters of [CodecCatalog#answerCodec(Codec, Codec)]; an audio RED the preferences put before Opus comes
    /// right before its primary codec, so the peer sends redundant audio}
    private List<Negotiated.CodecEntry> answerCodecs(RtpTransceiver transceiver, MediaDescription remote) {
        var local = transceiver.codecPreferences.isEmpty()
                ? CodecCatalog.ofKind(connection.configuration().codecs(), transceiver.kind())
                : transceiver.codecPreferences;
        var offered = remoteCodecs(remote);
        var media = new ArrayList<Negotiated.CodecEntry>();
        var mediaOrder = new ArrayList<Negotiated.CodecEntry>();
        var adopted = new HashSet<String>();
        for (var entry : offered) {
            if (CodecCatalog.isAuxiliary(entry.codec())) {
                continue;
            }
            var match = local.stream().filter(codec -> CodecCatalog.matches(codec, entry.codec())).findFirst();
            if (match.isEmpty()) {
                continue;
            }
            var feedback = entry.feedback().stream()
                    .filter(fb -> CodecCatalog.feedback(match.get()).contains(fb)).toList();
            media.add(new Negotiated.CodecEntry(entry.payloadType(), CodecCatalog.answerCodec(match.get(),
                    entry.codec()), feedback, OptionalInt.empty()));
            if (adopted.add(CodecCatalog.key(entry.codec()))) {
                adoptPayloadType(entry.codec(), entry.payloadType());
            }
        }
        if (!transceiver.codecPreferences.isEmpty()) {
            for (var preferred : transceiver.codecPreferences) {
                for (var entry : media) {
                    if (CodecCatalog.matches(preferred, entry.codec()) && !mediaOrder.contains(entry)) {
                        mediaOrder.add(entry);
                    }
                }
            }
        } else {
            mediaOrder.addAll(media);
        }
        var localRtx = local.stream().anyMatch(codec -> CodecCatalog.subtype(codec).equals(CodecCatalog.RTX));
        var result = new ArrayList<Negotiated.CodecEntry>();
        var included = new HashSet<Integer>();
        for (var entry : mediaOrder) {
            var rtx = localRtx ? rtxFor(offered, entry.payloadType()) : OptionalInt.empty();
            result.add(new Negotiated.CodecEntry(entry.payloadType(), entry.codec(), entry.feedback(), rtx));
            included.add(entry.payloadType());
        }
        for (var entry : offered) {
            var subtype = CodecCatalog.subtype(entry.codec());
            var supported = local.stream().anyMatch(codec -> CodecCatalog.subtype(codec).equals(subtype));
            if (!supported) {
                continue;
            }
            if (subtype.equals(CodecCatalog.RED) && transceiver.kind() == MediaKind.AUDIO) {
                var primary = redPrimary(entry.codec());
                if (primary.isPresent() && included.contains(primary.getAsInt())) {
                    var primaryIndex = -1;
                    for (var index = 0; index < result.size(); index++) {
                        if (result.get(index).payloadType() == primary.getAsInt()) {
                            primaryIndex = index;
                            break;
                        }
                    }
                    if (prefersRed(transceiver) && primaryIndex >= 0) {
                        result.add(primaryIndex, entry);
                    } else {
                        result.add(entry);
                    }
                }
            } else if (transceiver.kind() == MediaKind.VIDEO && (subtype.equals(CodecCatalog.RED)
                    || subtype.equals(CodecCatalog.ULPFEC) || CodecCatalog.isFlexfec(subtype))) {
                var rtx = subtype.equals(CodecCatalog.RED) && localRtx ? rtxFor(offered, entry.payloadType())
                        : OptionalInt.empty();
                result.add(new Negotiated.CodecEntry(entry.payloadType(), entry.codec(), List.of(), rtx));
            }
        }
        adoptAnswered(offered, result);
        return result;
    }

    /// {@return `codecs` with the feedback of one congestion control mechanism: neither `transport-cc` nor
    /// `goog-remb` when the answer carries `ack ccfb`, else no `goog-remb` when a codec keeps `transport-cc`}
    ///
    /// RFC 8888 section 6 has an answerer include only one of the congestion control feedback mechanisms an offer
    /// lists. The order is the one the transport generates feedback in, so an answer never names a mechanism that
    /// is not sent, and the same offer always gets the same choice.
    ///
    /// @param ccfb whether the answer section carries `a=rtcp-fb:* ack ccfb`
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    private static List<Negotiated.CodecEntry> oneCongestionControl(List<Negotiated.CodecEntry> codecs, boolean ccfb) {
        var transportCc = false;
        for (var entry : codecs) {
            transportCc |= entry.feedback().contains(CodecCatalog.TRANSPORT_CC);
        }
        if (!ccfb && !transportCc) {
            return codecs;
        }
        var result = new ArrayList<Negotiated.CodecEntry>(codecs.size());
        for (var entry : codecs) {
            var feedback = new ArrayList<>(entry.feedback());
            feedback.remove(CodecCatalog.GOOG_REMB);
            if (ccfb) {
                feedback.remove(CodecCatalog.TRANSPORT_CC);
            }
            result.add(feedback.size() == entry.feedback().size() ? entry : new Negotiated.CodecEntry(
                    entry.payloadType(), entry.codec(), List.copyOf(feedback), entry.rtxPayloadType()));
        }
        return result;
    }

    /// Records the payload types of the auxiliary formats an answer accepts, RTX, RED and FEC, under the keys the
    /// offer side looks them up by, so a later offer keeps each number on the configuration it names (RFC 3264
    /// section 8.3.2, RFC 9429 section 5.2.2).
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
    private void adoptAnswered(List<Negotiated.CodecEntry> offered, List<Negotiated.CodecEntry> answered) {
        var byType = new HashMap<Integer, Codec>();
        offered.forEach(entry -> byType.putIfAbsent(entry.payloadType(), entry.codec()));
        var adopted = new HashSet<String>();
        for (var entry : answered) {
            var codec = byType.getOrDefault(entry.payloadType(), entry.codec());
            if (CodecCatalog.isAuxiliary(codec) && adopted.add(CodecCatalog.key(codec))) {
                adoptPayloadType(CodecCatalog.key(codec), entry.payloadType());
            }
            if (entry.rtxPayloadType().isPresent() && adopted.add("rtx:" + CodecCatalog.key(codec))) {
                adoptPayloadType("rtx:" + CodecCatalog.key(codec), entry.rtxPayloadType().getAsInt());
            }
        }
    }

    /// {@return the payload type of the RTX format whose `apt` is `payloadType`, if offered}
    private static OptionalInt rtxFor(List<Negotiated.CodecEntry> offered, int payloadType) {
        for (var entry : offered) {
            if (CodecCatalog.subtype(entry.codec()).equals(CodecCatalog.RTX)
                    && CodecCatalog.parameter(entry.codec(), "apt").equals(Optional.of(Integer.toString(payloadType)))) {
                return OptionalInt.of(entry.payloadType());
            }
        }
        return OptionalInt.empty();
    }

    /// {@return the primary payload type an audio RED format's `a=fmtp` names, such as `111` in `111/111`}
    private static OptionalInt redPrimary(Codec red) {
        for (var key : red.formatParameters().keySet()) {
            var slash = key.indexOf('/');
            try {
                return OptionalInt.of(Integer.parseInt(slash < 0 ? key : key.substring(0, slash)));
            } catch (NumberFormatException exception) {
                return OptionalInt.empty();
            }
        }
        return OptionalInt.empty();
    }

    /// {@return the direction, from this side's point of view, an answer accepts an offered header extension in: the
    /// transceiver's direction for it intersected with the reverse of the offered one, or an empty optional when the
    /// transceiver does not negotiate it}
    private static Optional<MediaDirection> answerExtensionDirection(RtpTransceiver transceiver,
                                                                     SdpAttribute.Extmap extmap) {
        for (var extension : transceiver.headerExtensions) {
            if (extension.uri().equals(extmap.uri())) {
                if (extension.direction() == TransceiverDirection.STOPPED) {
                    return Optional.empty();
                }
                var offered = extmap.direction().orElse(MediaDirection.SENDRECV).reverse();
                return Optional.of(toSdp(extension.direction()).intersect(offered));
            }
        }
        return Optional.empty();
    }

    /// {@return whether a section, or the session level of its description, carries `a=cryptex`}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9335.html RFC 9335: Completely Encrypting RTP Header Extensions and Contributing Sources
    static boolean hasCryptex(SessionDescription description, MediaDescription section) {
        return description.attribute(section, SdpAttribute.Cryptex.class).isPresent();
    }

    /// {@return whether a section asks for RFC 8888 feedback: `a=rtcp-fb:* ack ccfb`, or `a=rtcp-fb:<pt> ack ccfb`
    /// for one of its formats, the form Chrome writes, once per codec}
    ///
    /// The feedback reports every packet of the RTP session whatever its payload type, so one payload type asking
    /// for it asks for the whole section.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
    static boolean hasCongestionControlFeedback(MediaDescription section) {
        return section.attributes(SdpAttribute.RtcpFb.class).stream()
                .anyMatch(feedback -> isCongestionControlFeedback(feedback) && (feedback.payloadType().isEmpty()
                        || section.formats().contains(Integer.toString(feedback.payloadType().getAsInt()))));
    }

    /// {@return whether a feedback attribute is the `ack ccfb` mechanism, whatever its payload type}
    private static boolean isCongestionControlFeedback(SdpAttribute.RtcpFb feedback) {
        return feedback.type().equals(CodecCatalog.CCFB.type()) && feedback.parameter().equals(CodecCatalog.CCFB.parameter());
    }

    /// {@return a rejected answer section: port `0`, the offered media type, protocol and formats}
    private static MediaDescription rejectAnswer(MediaDescription remote) {
        var builder = new SectionBuilder(remote.media(), 0, remote.protocol()).formats(remote.formats());
        builder.line(new SdpLine('c', "IN IP4 0.0.0.0"));
        remote.mid().ifPresent(mid -> builder.attribute(new SdpAttribute.Mid(mid)));
        return builder.build();
    }

    /// {@return a rejected offer section for a stopped transceiver or a dead section}
    private MediaDescription rejectedSection(Slot slot) {
        var previous = slot.previous();
        var media = previous != null ? previous.media() : slot.kind();
        var protocol = previous != null ? previous.protocol() : slot.data() ? SCTP_PROTOCOL : RTP_PROTOCOL;
        var formats = previous != null ? previous.formats() : List.<String>of();
        if (formats.isEmpty()) {
            formats = slot.data() ? List.of("webrtc-datachannel") : List.of("0");
        }
        var builder = new SectionBuilder(media, 0, protocol).formats(formats);
        builder.line(new SdpLine('c', "IN IP4 0.0.0.0"));
        if (slot.mid() != null) {
            builder.attribute(new SdpAttribute.Mid(slot.mid()));
        }
        if (!slot.data()) {
            builder.attribute(new SdpAttribute.Direction(MediaDirection.INACTIVE));
        }
        return builder.build();
    }

    /// Writes the data section with `protocol`, the offer's own in an answer.
    ///
    /// `UDP/DTLS/SCTP` and `TCP/DTLS/SCTP` carry the SCTP port in `a=sctp-port`; the legacy `DTLS/SCTP` of offers
    /// written before RFC 8841 carries it as the format, described by `a=sctpmap`.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    /// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
    private MediaDescription dataSection(String mid, int port, String protocol, boolean bundleOnly,
                                         SectionTransport transport) {
        var legacy = protocol.equals(LEGACY_SCTP_PROTOCOL);
        var sctp = connection.configuration().dataChannels();
        var builder = new SectionBuilder("application", port, protocol)
                .format(legacy ? Integer.toString(sctp.localPort()) : "webrtc-datachannel");
        builder.line(new SdpLine('c', "IN IP4 0.0.0.0"));
        transportAttributes(builder, transport);
        builder.attribute(new SdpAttribute.Mid(mid));
        if (bundleOnly) {
            builder.attribute(new SdpAttribute.BundleOnly());
        }
        if (legacy) {
            builder.line(SdpLine.attribute("sctpmap", sctp.localPort() + " webrtc-datachannel "
                    + LEGACY_SCTP_STREAMS));
        } else {
            builder.attribute(new SdpAttribute.SctpPort(sctp.localPort()));
        }
        builder.attribute(new SdpAttribute.MaxMessageSize(sctp.maxMessageSize()));
        return builder.build();
    }

    /// {@return the SCTP port of a remote data section: its `a=sctp-port`, else the format of a legacy `DTLS/SCTP`
    /// section, else the default}
    private static int remoteSctpPort(MediaDescription section) {
        var port = section.attribute(SdpAttribute.SctpPort.class).map(SdpAttribute.SctpPort::port);
        if (port.isPresent()) {
            return port.get();
        }
        if (section.protocol().equals(LEGACY_SCTP_PROTOCOL) && !section.formats().isEmpty()
                && CharScans.isDecimalDigits(section.formats().getFirst())) {
            try {
                var legacy = Integer.parseInt(section.formats().getFirst());
                if (legacy > 0 && legacy <= 65535) {
                    return legacy;
                }
            } catch (NumberFormatException ignored) {
                // a format that is no port leaves the default
            }
        }
        return DEFAULT_SCTP_PORT;
    }


    /// {@return the session-level lines: version, origin placeholder, name, timing, BUNDLE, mixed extensions,
    /// ICE-lite}
    private List<SdpLine> sessionLines(List<String> bundleMids, boolean allowMixed) {
        var lines = new ArrayList<SdpLine>();
        lines.add(new SdpLine('v', "0"));
        lines.add(new Origin("-", sessionId, Long.toString(sessionVersion), "IN", "IP4", "127.0.0.1").toLine());
        lines.add(new SdpLine('s', "-"));
        lines.add(new SdpLine('t', "0 0"));
        if (connection.configuration().iceLite()) {
            lines.add(new SdpAttribute.IceLite().toLine());
        }
        if (!bundleMids.isEmpty()) {
            lines.add(new SdpAttribute.Group(SdpAttribute.Group.BUNDLE, bundleMids).toLine());
        }
        if (allowMixed) {
            lines.add(new SdpAttribute.ExtmapAllowMixed().toLine());
        }
        lines.add(SdpLine.attribute("msid-semantic", " WMS"));
        return lines;
    }

    /// Fixes the session version of a created description: unchanged when only the version would differ from the
    /// last created one, incremented otherwise.
    private String finish(SessionDescription description) {
        var body = description.withLines(description.lines().stream()
                .filter(line -> line.type() != 'o').toList()).encode();
        if (lastCreatedBody != null && !body.equals(lastCreatedBody)) {
            sessionVersion++;
        }
        lastCreatedBody = body;
        var lines = description.lines().stream()
                .map(line -> line.type() == 'o'
                        ? new Origin("-", sessionId, Long.toString(sessionVersion), "IN", "IP4", "127.0.0.1").toLine() : line)
                .toList();
        return description.withLines(lines).encode();
    }

    /// Appends the ICE and DTLS attributes of a section.
    private void transportAttributes(SectionBuilder builder, SectionTransport transport) {
        builder.attribute(new SdpAttribute.IceUfrag(transport.ice().usernameFragment()));
        builder.attribute(new SdpAttribute.IcePwd(transport.ice().password()));
        builder.attribute(new SdpAttribute.IceOptions(List.of(TRICKLE, ICE2)));
        for (var fingerprint : connection.backend().fingerprints()) {
            builder.attribute(fingerprint);
        }
        builder.attribute(new SdpAttribute.Setup(transport.setup()));
        builder.attribute(new SdpAttribute.TlsId(transport.tlsId()));
    }

    /// {@return the `a=tls-id` of a local transport: the one the pending local description wrote for it, else the
    /// one of the negotiated transport that carries the section, else the one the current local description wrote,
    /// unless `restart` asks for a new one or there is none; repeated calls return the same new value until a local
    /// description applies it}
    ///
    /// The negotiated transport comes before the current local description, whose sections may each carry the
    /// value of their own transport: an initial offer gives every section that may run alone its own value, and an
    /// answer that accepts BUNDLE keeps only the tagged section's.
    ///
    /// @param transportId the identification tag of the section that carries the transport
    /// @param restart     whether the transport's DTLS association restarts, which needs a new value (RFC 8842
    ///                    section 5)
    private String localTlsId(String transportId, boolean restart) {
        var fresh = freshTlsIds.get(transportId);
        if (fresh != null) {
            return fresh;
        }
        if (!restart) {
            if (pendingLocal == null && negotiated != null) {
                var transport = negotiated.transports().stream()
                        .filter(candidate -> candidate.mids().contains(transportId)).findFirst();
                if (transport.isPresent()) {
                    return transport.get().localTlsId();
                }
            }
            var base = pendingLocal != null ? pendingLocal : currentLocal;
            if (base != null) {
                var applied = base.sdp().mediaByMid(transportId).flatMap(section -> base.sdp()
                        .attribute(transportSection(base.sdp(), section), SdpAttribute.TlsId.class));
                if (applied.isPresent()) {
                    return applied.get().id();
                }
            }
        }
        var created = randomToken(TLS_ID_LENGTH);
        freshTlsIds.put(transportId, created);
        return created;
    }

    /// {@return whether a remote offer asks for a new DTLS association on the transport a section ran in the
    /// current remote description: its `a=tls-id` or its set of fingerprints changed, or it offers the definite role
    /// whose complement [#answerSetup(SessionDescription, MediaDescription)] answers with swaps the role the
    /// transport established, as the negotiation then restarts DTLS}
    ///
    /// The answer to such an offer carries a fresh `a=tls-id` (RFC 8842 section 5), also when the offerer kept its
    /// own; an offer without `a=tls-id`, as a legacy peer sends, is answered without one (RFC 8842 section 5.3).
    ///
    /// The values of the negotiated transport that carries the section are the reference: in an initial offer each
    /// section that may run alone carries the values of its own transport, of which an accepted BUNDLE group keeps
    /// only the tagged section's.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
    private boolean remoteRestartsDtls(SessionDescription offer, MediaDescription section) {
        if (currentRemote == null) {
            return false;
        }
        var mid = section.mid().orElse(null);
        var previous = mid == null ? Optional.<MediaDescription>empty() : currentRemote.sdp().mediaByMid(mid);
        if (previous.isEmpty() || previous.get().isRejected()) {
            return false;
        }
        var after = transportSection(offer, section);
        var transport = negotiated == null ? Optional.<Negotiated.Transport>empty() : negotiated.transports().stream()
                .filter(candidate -> candidate.mids().contains(mid)).findFirst();
        if (transport.isPresent()) {
            var offeredSetup = offer.attribute(after, SdpAttribute.Setup.class).map(SdpAttribute.Setup::role)
                    .orElse(SetupRole.ACTIVE);
            var answeredRole = offeredSetup == SetupRole.ACTIVE ? DtlsRole.SERVER
                    : offeredSetup == SetupRole.PASSIVE ? DtlsRole.CLIENT : null;
            if (answeredRole != null && answeredRole != transport.get().dtlsRole()) {
                return true;
            }
            var newTlsId = offer.attribute(after, SdpAttribute.TlsId.class).map(SdpAttribute.TlsId::id);
            if (transport.get().remoteTlsId().isPresent() && newTlsId.isPresent()
                    && !transport.get().remoteTlsId().equals(newTlsId)) {
                return true;
            }
            return !new HashSet<>(transport.get().remoteFingerprints()).equals(fingerprintSet(offer, after));
        }
        var before = transportSection(currentRemote.sdp(), previous.get());
        var oldTlsId = currentRemote.sdp().attribute(before, SdpAttribute.TlsId.class);
        var newTlsId = offer.attribute(after, SdpAttribute.TlsId.class);
        if (oldTlsId.isPresent() && newTlsId.isPresent() && !oldTlsId.equals(newTlsId)) {
            return true;
        }
        return !fingerprintSet(currentRemote.sdp(), before).equals(fingerprintSet(offer, after));
    }

    /// {@return the fingerprints of a section, else of its session level, as a set}
    private static Set<SdpAttribute.Fingerprint> fingerprintSet(SessionDescription description,
                                                                MediaDescription section) {
        var fingerprints = section.attributes(SdpAttribute.Fingerprint.class);
        return new HashSet<>(fingerprints.isEmpty() ? description.attributes(SdpAttribute.Fingerprint.class)
                : fingerprints);
    }

    /// Appends the `a=msid` lines of a sender: one per stream, or one with stream id `-` without streams.
    private static void msidLines(SectionBuilder builder, RtpSender sender) {
        var streams = sender.streams();
        if (streams.isEmpty()) {
            builder.attribute(new SdpAttribute.Msid("-", Optional.of(sender.msidTrackId())));
        } else {
            for (var stream : streams) {
                builder.attribute(new SdpAttribute.Msid(stream, Optional.of(sender.msidTrackId())));
            }
        }
    }

    /// Appends the `a=ssrc-group` and `a=ssrc` lines of a sender without simulcast: its media source, its RTX
    /// source in an `FID` group when `rtx`, and its FlexFEC source in an `FEC-FR` group when `flexfec`.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc5576.html RFC 5576: Source-Specific Media Attributes in the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc5956.html RFC 5956: Forward Error Correction Grouping Semantics in the Session Description Protocol
    private void ssrcLines(SectionBuilder builder, RtpSender sender, Negotiated.SendLayer layer, boolean rtx,
                           boolean flexfec) {
        var msid = (sender.streams().isEmpty() ? "-" : sender.streams().getFirst()) + " " + sender.msidTrackId();
        var rtxSsrc = rtx ? layer.rtxSsrc() : OptionalLong.empty();
        var fecSsrc = flexfec ? layer.fecSsrc() : OptionalLong.empty();
        rtxSsrc.ifPresent(ssrc -> builder.attribute(new SdpAttribute.SsrcGroup(SdpAttribute.SsrcGroup.FID,
                List.of(layer.ssrc(), ssrc))));
        fecSsrc.ifPresent(ssrc -> builder.attribute(new SdpAttribute.SsrcGroup(SdpAttribute.SsrcGroup.FEC_FR,
                List.of(layer.ssrc(), ssrc))));
        builder.attribute(new SdpAttribute.Ssrc(layer.ssrc(), "cname", Optional.of(cname)));
        builder.attribute(new SdpAttribute.Ssrc(layer.ssrc(), "msid", Optional.of(msid)));
        for (var source : List.of(rtxSsrc, fecSsrc)) {
            if (source.isPresent()) {
                builder.attribute(new SdpAttribute.Ssrc(source.getAsLong(), "cname", Optional.of(cname)));
                builder.attribute(new SdpAttribute.Ssrc(source.getAsLong(), "msid", Optional.of(msid)));
            }
        }
    }

    /// Appends the payload types of the codecs to the `m=` line, each followed by that of its RTX format.
    private static void formats(SectionBuilder builder, List<Negotiated.CodecEntry> codecs) {
        for (var entry : codecs) {
            builder.format(Integer.toString(entry.payloadType()));
            entry.rtxPayloadType().ifPresent(rtx -> builder.format(Integer.toString(rtx)));
        }
    }

    /// {@return whether any codec has an RTX format}
    private static boolean hasRtx(List<Negotiated.CodecEntry> codecs) {
        return codecs.stream().anyMatch(entry -> entry.rtxPayloadType().isPresent());
    }

    /// {@return whether the codecs include a FlexFEC format}
    private static boolean hasFlexfec(List<Negotiated.CodecEntry> codecs) {
        return codecs.stream().anyMatch(entry -> CodecCatalog.isFlexfec(CodecCatalog.subtype(entry.codec())));
    }

    /// Appends `a=rtpmap`, `a=rtcp-fb` and `a=fmtp` for every codec and its RTX format, then the `a=ptime` and
    /// `a=maxptime` of an audio section.
    ///
    /// The `ptime` and `maxptime` format parameters of an audio codec are written as the section's `a=ptime` and
    /// `a=maxptime`, never inside `a=fmtp` (see [CodecCatalog#fmtpLine(Codec)]); a section has one of each, so the
    /// first codec that sets one gives it.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html#section-7 RFC 7587 section 7: Mapping to SDP Parameters
    private static void codecLines(SectionBuilder builder, List<Negotiated.CodecEntry> codecs) {
        var rtxLines = new ArrayList<Runnable>();
        var ptime = Optional.<String>empty();
        var maxPtime = Optional.<String>empty();
        for (var entry : codecs) {
            var codec = entry.codec();
            if (CodecCatalog.kindOf(codec) == MediaKind.AUDIO) {
                var own = Optional.ofNullable(codec.formatParameters().get(CodecCatalog.PTIME));
                var ownMax = Optional.ofNullable(codec.formatParameters().get(CodecCatalog.MAX_PTIME));
                ptime = ptime.or(() -> own);
                maxPtime = maxPtime.or(() -> ownMax);
            }
            var channels = CodecCatalog.kindOf(codec) == MediaKind.AUDIO && CodecCatalog.channels(codec) > 1
                    ? OptionalInt.of(CodecCatalog.channels(codec)) : OptionalInt.empty();
            builder.attribute(new SdpAttribute.Rtpmap(entry.payloadType(), encodingName(codec), codec.clockRate(),
                    channels));
            for (var feedback : entry.feedback()) {
                builder.attribute(new SdpAttribute.RtcpFb(OptionalInt.of(entry.payloadType()), feedback.type(),
                        feedback.parameter()));
            }
            CodecCatalog.fmtpLine(codec).or(() -> CodecCatalog.subtype(codec).equals(CodecCatalog.TELEPHONE_EVENT)
                            ? Optional.of("0-15") : Optional.empty())
                    .ifPresent(fmtp -> builder.attribute(new SdpAttribute.Fmtp(entry.payloadType(), fmtp)));
            if (entry.rtxPayloadType().isPresent()) {
                var rtxPt = entry.rtxPayloadType().getAsInt();
                builder.attribute(new SdpAttribute.Rtpmap(rtxPt, "rtx", codec.clockRate(), OptionalInt.empty()));
                builder.attribute(new SdpAttribute.Fmtp(rtxPt, "apt=" + entry.payloadType()));
            }
        }
        rtxLines.forEach(Runnable::run);
        ptime.flatMap(JsepEngine::milliseconds)
                .ifPresent(value -> builder.attribute(new SdpAttribute.Ptime(value)));
        maxPtime.flatMap(JsepEngine::milliseconds)
                .ifPresent(value -> builder.attribute(new SdpAttribute.MaxPtime(value)));
    }

    /// {@return a positive packet duration in milliseconds, or an empty optional when `text` is not one}
    private static Optional<Integer> milliseconds(String text) {
        try {
            var value = Integer.parseInt(text.trim());
            return value > 0 ? Optional.of(value) : Optional.empty();
        } catch (NumberFormatException exception) {
            return Optional.empty();
        }
    }

    /// {@return the encoding name an `a=rtpmap` line writes for a codec: the media subtype as the codec spells it}
    private static String encodingName(Codec codec) {
        return codec.mimeType().substring(codec.mimeType().indexOf('/') + 1);
    }

    /// {@return a copy of `codec` with other format parameters}
    private static Codec withParameters(Codec codec, Map<String, String> parameters) {
        return new Codec(codec.mimeType(), codec.clockRate(), codec.channels(), parameters);
    }


    /// Applies a local description, the JSEP `setLocalDescription`.
    ///
    /// @return the negotiation the description completes, or an empty optional for an offer
    Optional<Negotiated> setLocalDescription(JsepDescription description) {
        if (description.type() == JsepType.ROLLBACK) {
            rollbackOffer();
            return Optional.empty();
        }
        // An empty description stands for a new one of its type: the last created one may no longer describe the
        // transceivers, the data channel request or a requested ICE restart, which webrtc-pc then creates anew
        var text = description.sdp().isBlank()
                ? description.type() == JsepType.OFFER ? createOffer(OfferOptions.DEFAULT).sdp() : createAnswer().sdp()
                : description.sdp();
        var type = description.type();
        switch (type) {
            case OFFER -> {
                if (state != SignalingState.STABLE && state != SignalingState.HAVE_LOCAL_OFFER) {
                    throw new InvalidStateException("cannot apply a local offer in state " + state);
                }
            }
            case ANSWER, PRANSWER -> {
                if (state != SignalingState.HAVE_REMOTE_OFFER && state != SignalingState.HAVE_LOCAL_PRANSWER) {
                    throw new InvalidStateException("cannot apply a local answer in state " + state);
                }
            }
            case ROLLBACK -> throw new AssertionError();
        }
        var created = type == JsepType.OFFER ? lastCreatedOffer : lastCreatedAnswer;
        if (created == null) {
            throw new InvalidModificationException("no " + type.value() + " was created to apply");
        }
        var written = parse(text);
        if (!text.equals(created)) {
            SdpMungingRules.check(parse(created), written);
        }
        var unwrittenMids = type == JsepType.OFFER ? Set.<String>of() : pendingRemote.unwrittenMids();
        var parsed = unwrittenMids.isEmpty() ? written
                : withUnwrittenMids(written, pendingRemote.sdp(), unwrittenMids);
        checkLocalStructure(parsed, type);
        var allRejected = parsed.media().stream().allMatch(MediaDescription::isRejected);
        var fallback = localIce != null ? localIce : nextIce;
        // the munging rules keep every ICE line, so the applied description runs on the credentials it was drawn
        // from when it was created
        var drawnFrom = type == JsepType.OFFER ? lastCreatedOfferIce : lastCreatedAnswerIce;
        var carriesIce = iceCredentials(parsed).isPresent();
        var credentials = iceCredentials(parsed).map(ignored -> drawnFrom)
                .or(() -> allRejected ? Optional.ofNullable(fallback) : Optional.empty()).orElseThrow(
                        () -> new InvalidModificationException("the description carries no ICE credentials"));
        for (var transceiver : List.copyOf(connection.transceiverList())) {
            if (transceiver.stopped && transceiver.mid == null) {
                connection.removeTransceiver(transceiver);
            }
        }
        if (type == JsepType.OFFER) {
            if (state == SignalingState.STABLE) {
                stable = snapshot();
            }
            // The ids an offer allocates are kept only once it is applied, after the snapshot a rollback restores
            parsed.media().forEach(section -> extmaps(parsed, section)
                    .forEach(extmap -> adoptExtensionId(extmap.uri(), extmap.id())));
            for (var index = 0; index < parsed.media().size(); index++) {
                var section = parsed.media().get(index);
                var mid = section.mid().orElse(null);
                if (mid == null) {
                    continue;
                }
                if (section.media().equals("application")) {
                    dataMid = mid;
                    continue;
                }
                var transceiver = lastOfferAssignments.get(mid);
                if (transceiver != null && transceiver.mid == null) {
                    transceiver.mid = mid;
                    transceiver.mLineIndex = index;
                }
            }
            var restart = localIce != null && !localIce.equals(credentials);
            localIce = credentials;
            pinnedIce = lastCreatedOfferPins;
            nextPinnedIce.clear();
            settleIceRestart(credentials, carriesIce);
            freshTlsIds.clear();
            pendingLocal = remembered(new Description(JsepType.OFFER, parsed));
            localTransportOf = proposeLocalTransports(parsed);
            offeredTransportOf = Map.copyOf(localTransportOf);
            setState(SignalingState.HAVE_LOCAL_OFFER);
            startGathering(restart);
            return Optional.empty();
        }
        var restart = localIce != null && !localIce.equals(credentials);
        localIce = credentials;
        pinnedIce = lastCreatedAnswerPins;
        nextPinnedIce.clear();
        settleIceRestart(credentials, carriesIce);
        freshTlsIds.clear();
        var offer = pendingRemote.sdp();
        if (type == JsepType.PRANSWER) {
            pendingLocal = remembered(new Description(JsepType.PRANSWER, parsed, unwrittenMids));
            var result = negotiate(offer, parsed, false);
            provisional = result;
            applyProvisionalAnswer(result, parsed, true);
            setState(SignalingState.HAVE_LOCAL_PRANSWER);
            startGathering(restart);
            processLocalAnswerRemovals(parsed);
            return Optional.of(result);
        }
        currentLocal = remembered(new Description(JsepType.ANSWER, parsed, unwrittenMids));
        currentRemote = pendingRemote;
        bindExtensionIds(offer);
        bindExtensionIds(parsed);
        pendingLocal = null;
        pendingRemote = null;
        forgetCreatedDescriptions();
        var result = negotiate(offer, parsed, false);
        finishNegotiation(result);
        setState(SignalingState.STABLE);
        // The signaling change belongs to applying the description; the gathering-state change the transports raise
        // follows it, as webrtc-pc queues the ICE agent's gathering task after the description is set
        startGathering(restart);
        processLocalAnswerRemovals(parsed);
        return Optional.of(result);
    }

    /// Forgets the last offer and answer created, as webrtc-pc sets `[[LastCreatedOffer]]` and
    /// `[[LastCreatedAnswer]]` to `""` when an answer completes the exchange: a description created before can no
    /// longer be applied, since it no longer describes the transceivers.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void forgetCreatedDescriptions() {
        lastCreatedOffer = null;
        lastCreatedOfferIce = null;
        lastCreatedOfferPins = Map.of();
        lastCreatedAnswer = null;
        lastCreatedAnswerIce = null;
        lastCreatedAnswerPins = Map.of();
    }

    /// Fails, changing nothing, for a local description whose media sections do not fit the session.
    ///
    /// An answer has exactly the sections of the pending remote offer, in order, with their media types and
    /// identification tags. An offer keeps every section of the current local description in place: none removed,
    /// and each one that neither side rejected with its media type and identification tag. A description created
    /// before the session changed, such as an offer created before a remote offer was answered, or an answer created
    /// for an earlier remote offer, fails here.
    ///
    /// @throws InvalidModificationException if the sections do not fit
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html#section-5.2.2 RFC 9429 section 5.2.2: Subsequent Offers
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html#section-5.3.2 RFC 9429 section 5.3.2: Subsequent Answers
    private void checkLocalStructure(SessionDescription parsed, JsepType type) {
        var sections = parsed.media();
        if (type != JsepType.OFFER) {
            var offered = pendingRemote.sdp().media();
            if (sections.size() != offered.size()) {
                throw new InvalidModificationException("the answer has " + sections.size()
                        + " media sections, the remote offer " + offered.size());
            }
            for (var index = 0; index < sections.size(); index++) {
                var section = sections.get(index);
                var offer = offered.get(index);
                if (!section.media().equals(offer.media()) || !section.mid().equals(offer.mid())) {
                    throw new InvalidModificationException("media section " + index
                            + " of the answer does not answer that of the remote offer");
                }
            }
            return;
        }
        if (currentLocal == null) {
            return;
        }
        var session = currentLocal.sdp().media();
        if (sections.size() < session.size()) {
            throw new InvalidModificationException("the offer has " + sections.size()
                    + " media sections, the session " + session.size());
        }
        for (var index = 0; index < session.size(); index++) {
            var before = session.get(index);
            var remote = currentRemote == null ? List.<MediaDescription>of() : currentRemote.sdp().media();
            var rejected = before.isRejected() || index >= remote.size() || remote.get(index).isRejected();
            var section = sections.get(index);
            if (!rejected && (!section.media().equals(before.media()) || !section.mid().equals(before.mid()))) {
                throw new InvalidModificationException("media section " + index
                        + " of the offer does not keep the media type and identification tag of the session");
            }
        }
    }

    /// Applies a remote description, the JSEP `setRemoteDescription`.
    ///
    /// @return the negotiation the description completes, or an empty optional for an offer
    Optional<Negotiated> setRemoteDescription(JsepDescription description) {
        if (description.type() == JsepType.ROLLBACK) {
            rollbackOffer();
            return Optional.empty();
        }
        var type = description.type();
        // The implicit rollback is a step of its own, applied before the offer is parsed or checked, so a remote offer
        // that fails for any reason leaves the connection rolled back to stable
        if (type == JsepType.OFFER && state == SignalingState.HAVE_LOCAL_OFFER) {
            rollback();
        }
        // A type that does not fit the signaling state is refused before the description is parsed, so a malformed
        // description of the wrong type fails with the state error, as the failure steps of webrtc-pc order them
        switch (type) {
            case OFFER -> {
                if (state != SignalingState.STABLE && state != SignalingState.HAVE_REMOTE_OFFER) {
                    throw new InvalidStateException("cannot apply a remote offer in state " + state);
                }
            }
            case ANSWER, PRANSWER -> {
                if (state != SignalingState.HAVE_LOCAL_OFFER && state != SignalingState.HAVE_REMOTE_PRANSWER) {
                    throw new InvalidStateException("cannot apply a remote answer in state " + state);
                }
            }
            case ROLLBACK -> throw new AssertionError();
        }
        var parsed = parse(description.sdp());
        var generatedMids = Set.<String>of();
        if (type == JsepType.OFFER) {
            var given = withGeneratedMids(parsed);
            generatedMids = generatedMids(parsed, given);
            parsed = given;
        } else if (pendingLocal != null) {
            parsed = withOfferedMids(parsed, pendingLocal.sdp());
        }
        if (type == JsepType.OFFER || pendingLocal != null) {
            parsed = withUngroupedBundleOnlyRejected(parsed, type == JsepType.OFFER ? null : pendingLocal.sdp());
        }
        RemoteDescriptionValidator.validate(parsed, type, type == JsepType.OFFER ? null : pendingLocal.sdp(),
                currentLocal == null ? null : currentLocal.sdp(), currentRemote == null ? null : currentRemote.sdp());
        if (type == JsepType.OFFER) {
            if (state == SignalingState.STABLE) {
                stable = snapshot();
            } else {
                releaseReplacedOffer(parsed);
            }
            associateRemoteOffer(parsed);
            pendingRemote = remembered(new Description(JsepType.OFFER, parsed, generatedMids));
            // An offer or answer created before this remote offer describes another session
            forgetCreatedDescriptions();
            stopRejected(parsed);
            setState(SignalingState.HAVE_REMOTE_OFFER);
            processRemoteTracks(parsed);
            return Optional.empty();
        }
        if (provisional != null && state == SignalingState.HAVE_REMOTE_PRANSWER) {
            checkForkedAnswer(parsed);
        }
        checkAnsweredTransports(parsed);
        var offer = pendingLocal.sdp();
        if (type == JsepType.PRANSWER) {
            pendingRemote = remembered(new Description(JsepType.PRANSWER, parsed));
            var result = negotiate(offer, parsed, true);
            provisional = result;
            applyProvisionalAnswer(result, parsed, false);
            stopRejected(parsed);
            setState(SignalingState.HAVE_REMOTE_PRANSWER);
            processRemoteTracks(parsed);
            return Optional.of(result);
        }
        currentRemote = remembered(new Description(JsepType.ANSWER, parsed));
        currentLocal = pendingLocal;
        bindExtensionIds(parsed);
        pendingLocal = null;
        pendingRemote = null;
        forgetCreatedDescriptions();
        var result = negotiate(offer, parsed, true);
        finishNegotiation(result);
        // signalingstatechange first, then the mutes and the track events, as the W3C "set the description" orders
        setState(SignalingState.STABLE);
        processRemoteTracks(parsed);
        return Optional.of(result);
    }

    /// {@return a remote description whose `bundle-only` sections outside a BUNDLE group read as rejected}
    ///
    /// A zero port marks a `bundle-only` section live only inside a BUNDLE group: a remote offer's such section
    /// that no group lists loses its `a=bundle-only` line, and a remote answer's section that accepts a section
    /// this side offered `bundle-only` without bundling it gets port zero, as a normal answer to a zero port
    /// does. A peer that does not negotiate BUNDLE so leaves one section to a max-bundle offerer.
    ///
    /// @param offer the local offer a remote answer answers, or `null` for a remote offer
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
    private static SessionDescription withUngroupedBundleOnlyRejected(SessionDescription remote,
                                                                      SessionDescription offer) {
        var grouped = new HashSet<String>();
        remote.bundleGroups().forEach(group -> grouped.addAll(group.mids()));
        var media = new ArrayList<MediaDescription>(remote.media().size());
        var changed = false;
        for (var index = 0; index < remote.media().size(); index++) {
            var section = remote.media().get(index);
            var inGroup = section.mid().filter(grouped::contains).isPresent();
            if (offer == null) {
                if (section.port() == 0 && section.hasAttribute("bundle-only") && !inGroup) {
                    section = section.withoutAttributes("bundle-only");
                    changed = true;
                }
            } else if (index < offer.media().size()) {
                var offered = offer.media().get(index);
                if (offered.port() == 0 && offered.hasAttribute("bundle-only") && section.port() != 0 && !inGroup) {
                    section = section.withPort(0);
                    changed = true;
                }
            }
            media.add(section);
        }
        return changed ? remote.withMedia(media) : remote;
    }

    /// {@return a remote offer whose sections without `a=mid` carry one, as RFC 9429 section 5.10 has an
    /// implementation do for a legacy endpoint that writes none}
    ///
    /// Only an offer without a BUNDLE group is given mids, since a group names its sections by theirs; a section
    /// keeps the mid it was given in the current remote description, so a subsequent offer of the same endpoint
    /// still matches, and a new one gets a random tag no section or transceiver uses. A rejected section keeps none.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html#section-5.10 RFC 9429 section 5.10: Applying a Remote Description
    private SessionDescription withGeneratedMids(SessionDescription offer) {
        if (!offer.bundleGroups().isEmpty()
                || offer.media().stream().noneMatch(section -> section.mid().isEmpty() && !section.isRejected())) {
            return offer;
        }
        var used = new HashSet<String>();
        offer.media().forEach(section -> section.mid().ifPresent(used::add));
        var taken = new HashSet<String>(used);
        for (var transceiver : connection.transceiverList()) {
            if (transceiver.mid != null) {
                taken.add(transceiver.mid);
            }
        }
        var previous = currentRemote == null ? List.<MediaDescription>of() : currentRemote.sdp().media();
        var media = new ArrayList<MediaDescription>(offer.media().size());
        for (var index = 0; index < offer.media().size(); index++) {
            var section = offer.media().get(index);
            if (section.mid().isPresent() || section.isRejected()) {
                media.add(section);
                continue;
            }
            var kept = index < previous.size() ? previous.get(index).mid().filter(used::add) : Optional.<String>empty();
            var mid = kept.orElse(null);
            while (mid == null) {
                var candidate = generatedMid();
                if (!taken.contains(candidate) && used.add(candidate)) {
                    mid = candidate;
                }
            }
            taken.add(mid);
            media.add(section.withAttribute(new SdpAttribute.Mid(mid)));
        }
        return offer.withMedia(media);
    }

    /// {@return the identification tags `given` carries in sections `offer` writes without one}
    private static Set<String> generatedMids(SessionDescription offer, SessionDescription given) {
        if (given == offer) {
            return Set.of();
        }
        var generated = new HashSet<String>();
        for (var index = 0; index < offer.media().size(); index++) {
            if (offer.media().get(index).mid().isEmpty()) {
                given.media().get(index).mid().ifPresent(generated::add);
            }
        }
        return Set.copyOf(generated);
    }

    /// {@return `description` without the `a=mid` lines of the sections tagged with one of `mids`}
    private static SessionDescription withoutMids(SessionDescription description, Set<String> mids) {
        if (mids.isEmpty()) {
            return description;
        }
        var media = new ArrayList<MediaDescription>(description.media().size());
        for (var section : description.media()) {
            media.add(section.mid().filter(mids::contains).isPresent() ? section.withoutAttributes("mid") : section);
        }
        return description.withMedia(media);
    }

    /// {@return a local answer whose sections without `a=mid` carry the tag of the remote offer's section at their
    /// index, when that tag is one of `mids`, the tags generated for the offer, which the answer leaves out}
    private static SessionDescription withUnwrittenMids(SessionDescription answer, SessionDescription offer,
                                                        Set<String> mids) {
        var media = new ArrayList<MediaDescription>(answer.media().size());
        for (var index = 0; index < answer.media().size(); index++) {
            var section = answer.media().get(index);
            if (section.mid().isEmpty() && index < offer.media().size()) {
                var offered = offer.media().get(index).mid().filter(mids::contains);
                if (offered.isPresent()) {
                    section = section.withAttribute(new SdpAttribute.Mid(offered.get()));
                }
            }
            media.add(section);
        }
        return answer.withMedia(media);
    }

    /// {@return a remote answer whose live sections without `a=mid` carry the mid of the offer's section at their
    /// index, as RFC 9429 section 5.10 has an implementation do for an answerer that does not support the MID
    /// extension}
    ///
    /// RFC 5888 section 9.1 lets an answerer that does not support grouping leave out `a=group` and `a=mid`, and an
    /// answer's sections match the offer's by index, so the offer's tag names the section either way. A section a
    /// BUNDLE group of the answer names by the offer's tag keeps no mid: a group names its sections by theirs, so
    /// such an answer is malformed and the validator refuses it. A section of an answer with more sections than the
    /// offer, or whose offered section has no mid, is left as it is.
    ///
    /// @param offer the pending local offer the answer answers
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html#section-5.10 RFC 9429 section 5.10: Applying a Remote Description
    /// @spec https://www.rfc-editor.org/rfc/rfc5888.html RFC 5888: The Session Description Protocol (SDP) Grouping Framework
    private static SessionDescription withOfferedMids(SessionDescription answer, SessionDescription offer) {
        if (answer.media().stream().noneMatch(section -> section.mid().isEmpty() && !section.isRejected())) {
            return answer;
        }
        var grouped = new HashSet<String>();
        answer.bundleGroups().forEach(group -> grouped.addAll(group.mids()));
        var used = new HashSet<String>();
        answer.media().forEach(section -> section.mid().ifPresent(used::add));
        var media = new ArrayList<MediaDescription>(answer.media().size());
        for (var index = 0; index < answer.media().size(); index++) {
            var section = answer.media().get(index);
            if (section.mid().isEmpty() && !section.isRejected() && index < offer.media().size()) {
                var offered = offer.media().get(index).mid()
                        .filter(mid -> !grouped.contains(mid))
                        .filter(used::add);
                if (offered.isPresent()) {
                    section = section.withAttribute(new SdpAttribute.Mid(offered.get()));
                }
            }
            media.add(section);
        }
        return answer.withMedia(media);
    }

    /// {@return a random identification tag of eight lower-case letters and digits}
    private String generatedMid() {
        var builder = new StringBuilder(8);
        for (var index = 0; index < 8; index++) {
            builder.append(MID_CHARS.charAt(random.nextInt(MID_CHARS.length())));
        }
        return builder.toString();
    }

    /// Undoes what the pending remote offer bound that `offer`, which replaces it, does not carry, as a rollback
    /// would: a transceiver whose tag names no section of its media type in `offer` gets back what it held when the
    /// connection last left `STABLE`, so one the replaced offer created is stopped and removed, and one it bound
    /// loses its tag and can be offered again; the data section's tag goes back too. Left bound, such a transceiver
    /// would keep a tag no description has a section for, which no offer covers and the negotiation-needed check
    /// never accepts.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void releaseReplacedOffer(SessionDescription offer) {
        var snapshot = stable;
        if (snapshot == null) {
            return;
        }
        var sections = byMid(offer);
        for (var transceiver : List.copyOf(connection.transceiverList())) {
            var fields = snapshot.fields().get(transceiver);
            if (transceiver.mid == null || (fields != null && fields[0] != null)) {
                continue;
            }
            var section = sections.get(transceiver.mid);
            if (section != null && section.media().equals(kindName(transceiver.kind()))) {
                continue;
            }
            restoreStable(transceiver, fields);
            // stop() leaves a transceiver whose section the replaced offer gave it stopping; with no section left to
            // reject it stops at once, as after a rollback
            if (transceiver.stopping && transceiver.mid == null) {
                transceiver.stopped = true;
            }
        }
        if (dataMid != null && !Optional.ofNullable(sections.get(dataMid))
                .filter(section -> section.media().equals("application")).isPresent()) {
            dataMid = snapshot.dataMid();
        }
    }

    /// Binds the sections of a remote offer to transceivers, creating one for each section no transceiver takes.
    private void associateRemoteOffer(SessionDescription offer) {
        for (var index = 0; index < offer.media().size(); index++) {
            var section = offer.media().get(index);
            var mid = section.mid().orElse(null);
            if (mid == null) {
                continue;
            }
            if (section.media().equals("application")) {
                if (answeredDataMid(offer).filter(mid::equals).isPresent()) {
                    dataMid = mid;
                }
                continue;
            }
            var kind = kindOf(section.media());
            if (kind.isEmpty() || !isDtlsSrtp(offer, section)) {
                continue;
            }
            var transceiver = transceiverByMid(mid);
            // A transceiver addTrack created takes a section only when the peer receives on it (RFC 9429 section
            // 5.10): bound to a sendonly or inactive one, its track could be sent on no section
            if (transceiver == null && !section.isRejected()) {
                var receives = offer.direction(section).receives();
                for (var candidate : connection.transceiverList()) {
                    if (receives && candidate.mid == null && candidate.kind() == kind.get() && !candidate.stopped
                            && !candidate.stopping && candidate.usedByAddTrack && !candidate.createdByRemote) {
                        transceiver = candidate;
                        break;
                    }
                }
                if (transceiver == null) {
                    transceiver = connection.createRemoteTransceiver(kind.get());
                }
            }
            if (transceiver != null && transceiver.mid == null) {
                transceiver.mid = mid;
                transceiver.mLineIndex = index;
            }
            if (transceiver != null && !section.isRejected() && kind.get() == MediaKind.VIDEO) {
                transceiver.sender().proposeSimulcast(requestedSimulcast(section));
            }
        }
    }

    /// {@return the `a=rid recv` lines of a section by RTP stream id, the first line of each id}
    private static Map<String, SdpAttribute.Rid> recvRids(MediaDescription section) {
        var result = new LinkedHashMap<String, SdpAttribute.Rid>();
        for (var rid : section.attributes(SdpAttribute.Rid.class)) {
            if (rid.direction() == SdpAttribute.Rid.Direction.RECV) {
                result.putIfAbsent(rid.id(), rid);
            }
        }
        return result;
    }

    /// {@return the media codecs among `entries`, in order, without the retransmission, redundancy, FEC and
    /// telephone-event formats: the first is the one an encoding without a `codec` member sends}
    static List<Negotiated.CodecEntry> mediaCodecs(List<Negotiated.CodecEntry> entries) {
        return entries.stream().filter(entry -> switch (CodecCatalog.subtype(entry.codec())) {
            case CodecCatalog.RTX, CodecCatalog.RED, CodecCatalog.ULPFEC, CodecCatalog.FLEXFEC,
                 CodecCatalog.FLEXFEC_03, CodecCatalog.TELEPHONE_EVENT -> false;
            default -> true;
        }).toList();
    }

    /// {@return `encoding` narrowed to what the `a=rid recv` line `rid` lets its receiver take, or an empty optional
    /// when the line has a restriction Parley cannot meet or allows none of the encoding's codecs}
    ///
    /// A `max-br` restriction caps the encoding's bitrate, which the bandwidth allocation never exceeds, and
    /// `max-fps` its frame rate; both reach the track's encoder through [LocalTrackEvent.EncodingChanged]. The
    /// resolution, frame-size, pixel-rate, bits-per-pixel and dependency restrictions describe frames the
    /// application's encoder makes, which a codec-agnostic sender cannot enforce, so a line with one, or with a
    /// restriction RFC 8851 does not define, is not met. A `pt=` list limits the encoding to those codecs: one
    /// whose `codec` member names another is not met, and one without a `codec` member sends the first listed
    /// codec when the section's default is not listed.
    ///
    /// @param mediaCodecs the section's media codecs, in order, as [#mediaCodecs(List)] gives them
    /// @spec https://www.rfc-editor.org/rfc/rfc8851.html RFC 8851: RTP Payload Format Restrictions
    static Optional<Encoding> restrictedEncoding(Encoding encoding, SdpAttribute.Rid rid,
                                                 List<Negotiated.CodecEntry> mediaCodecs) {
        var result = encoding;
        for (var restriction : rid.restrictions().entrySet()) {
            switch (restriction.getKey()) {
                case "max-br" -> {
                    var bitrate = positiveLong(restriction.getValue());
                    if (bitrate.isEmpty()) {
                        return Optional.empty();
                    }
                    var cap = bitrate.getAsLong();
                    result = result.withMaxBitrate(Math.min(cap, result.maxBitrate().orElse(cap)));
                }
                case "max-fps" -> {
                    var framerate = positiveDouble(restriction.getValue());
                    if (framerate.isEmpty()) {
                        return Optional.empty();
                    }
                    var cap = framerate.getAsDouble();
                    result = result.withMaxFramerate(Math.min(cap, result.maxFramerate().orElse(cap)));
                }
                default -> {
                    return Optional.empty();
                }
            }
        }
        if (rid.payloadTypes().isEmpty()) {
            return Optional.of(result);
        }
        var allowed = mediaCodecs.stream().filter(entry -> rid.payloadTypes().contains(entry.payloadType()))
                .toList();
        if (allowed.isEmpty()) {
            return Optional.empty();
        }
        if (result.codec().isPresent()) {
            var wanted = result.codec().get();
            return allowed.stream().anyMatch(entry -> CodecCatalog.matches(entry.codec(), wanted))
                    ? Optional.of(result) : Optional.empty();
        }
        return allowed.contains(mediaCodecs.getFirst()) ? Optional.of(result)
                : Optional.of(result.withCodec(allowed.getFirst().codec()));
    }

    /// {@return the positive decimal integer `text` holds, or an empty optional when it holds anything else}
    private static OptionalLong positiveLong(String text) {
        if (text.isEmpty() || text.length() > 18 || !CharScans.isDecimalDigits(text)) {
            return OptionalLong.empty();
        }
        var value = Long.parseLong(text);
        return value > 0 ? OptionalLong.of(value) : OptionalLong.empty();
    }

    /// {@return the positive decimal number `text` holds, an integer or with a fraction, or an empty optional when
    /// it holds anything else}
    private static OptionalDouble positiveDouble(String text) {
        if (text.length() > 32 || !DECIMAL.matcher(text).matches()) {
            return OptionalDouble.empty();
        }
        var value = Double.parseDouble(text);
        return value > 0 && Double.isFinite(value) ? OptionalDouble.of(value) : OptionalDouble.empty();
    }

    /// {@return the `a=simulcast` attribute of a section, or an empty optional when it has none or several}
    ///
    /// An answerer that receives several `a=simulcast` lines in one media section disables simulcast for it, and
    /// the section is read as having none on both sides, so the sender keeps a single encoding.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8853.html RFC 8853: Using Simulcast in Session Description Protocol (SDP) and RTP Sessions
    private static Optional<SdpAttribute.Simulcast> simulcast(MediaDescription section) {
        return section.attributes("simulcast").size() > 1 ? Optional.empty()
                : section.attribute(SdpAttribute.Simulcast.class);
    }

    /// {@return the RTP stream ids a remote offer's section asks to receive as simulcast, in the order of its
    /// `a=simulcast` receive list: the first alternative of each stream that an `a=rid recv` line declares, at most
    /// [#MAX_SIMULCAST_LAYERS]}
    ///
    /// A line with a restriction Parley cannot meet, by [#restrictedEncoding(Encoding, SdpAttribute.Rid, List)],
    /// declares nothing, as the answer discards it; its `pt=` list is checked when the answer is written.
    private static List<String> requestedSimulcast(MediaDescription section) {
        var receive = simulcast(section).map(SdpAttribute.Simulcast::receive)
                .orElse(List.of());
        if (receive.isEmpty()) {
            return List.of();
        }
        var declared = new HashSet<String>();
        recvRids(section).forEach((id, rid) -> {
            var restrictionsOnly = new SdpAttribute.Rid(id, rid.direction(), List.of(), rid.restrictions());
            if (restrictedEncoding(Encoding.defaults(), restrictionsOnly, List.of()).isPresent()) {
                declared.add(id);
            }
        });
        return acceptedStreams(receive, declared).stream().map(stream -> stream.getFirst().rid()).toList();
    }

    /// Announces the tracks a remote description starts sending and mutes those it stops, the W3C process of
    /// remote track addition and removal; a track the description stops stays muted whatever packets the peer sent
    /// before it applied the exchange, until a later description has it send again. A change of the streams of a
    /// track already announced raises [PeerConnectionEvent.TrackStreamsChanged], and the track is announced again,
    /// with its new streams, when its `a=msid` lines name a stream it was not associated with, as the W3C "set the
    /// associated remote streams" has it.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void processRemoteTracks(SessionDescription remote) {
        for (var section : remote.media()) {
            var mid = section.mid().orElse(null);
            if (mid == null || section.media().equals("application")) {
                continue;
            }
            var transceiver = transceiverByMid(mid);
            if (transceiver == null) {
                continue;
            }
            var sends = !section.isRejected() && remote.direction(section).sends();
            transceiver.receiver().track().expectMedia(sends);
            if (sends) {
                var streams = remoteStreams(section);
                if (!transceiver.receiving) {
                    transceiver.receiving = true;
                    if (transceiver.announced) {
                        // a track the application was told of resumes: the streams the pause removed join again
                        associateRemoteStreams(transceiver, streams);
                    } else {
                        transceiver.remoteStreams = streams;
                        transceiver.announced = true;
                    }
                    connection.announceTrack(transceiver, streams);
                } else if (associateRemoteStreams(transceiver, streams)) {
                    connection.announceTrack(transceiver, streams);
                }
            } else if (transceiver.receiving) {
                transceiver.receiving = false;
                associateRemoteStreams(transceiver, List.of());
                transceiver.receiver().track().mute();
            }
        }
    }

    /// Sets the streams the remote track of a transceiver belongs to, the W3C "set the associated remote streams",
    /// raising [PeerConnectionEvent.TrackStreamsChanged] when the set of ids changes.
    ///
    /// @return whether a stream id was added
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private boolean associateRemoteStreams(RtpTransceiver transceiver, List<String> streams) {
        var previous = transceiver.remoteStreams;
        transceiver.remoteStreams = streams;
        var added = streams.stream().filter(id -> !previous.contains(id)).toList();
        var removed = previous.stream().filter(id -> !streams.contains(id)).toList();
        if (!added.isEmpty() || !removed.isEmpty()) {
            connection.trackStreamsChanged(transceiver, streams, added, removed);
        }
        return !added.isEmpty();
    }

    /// {@return the ids of the media streams the remote track of `section` belongs to}
    ///
    /// A section with `a=msid` lines names its streams, none for the `-` stream id; a section with none, as legacy
    /// and SIP endpoints send, puts its track in the session's "default" stream, one id for every such track of the
    /// connection, so their audio and video group together as they do in a browser.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    /// @spec https://www.rfc-editor.org/rfc/rfc8830.html RFC 8830: WebRTC MediaStream Identification in the Session Description Protocol
    private List<String> remoteStreams(MediaDescription section) {
        var msids = section.attributes(SdpAttribute.Msid.class);
        if (msids.isEmpty()) {
            return List.of(defaultRemoteStream);
        }
        return msids.stream().map(SdpAttribute.Msid::streamId).filter(stream -> !stream.equals("-")).distinct()
                .toList();
    }

    /// Mutes the tracks a local answer or provisional answer stops receiving, the W3C process of remote track
    /// removal that "set the description" runs for an answer of either origin whose direction no longer receives;
    /// the transceiver then counts as not receiving, so the next description that has the peer send announces its
    /// track again. A track the answer receives, on a section the answered offer sends on, expects media again, as
    /// "set the description" makes the transceiver receptive for a local description of any type whose direction
    /// receives: the next packet unmutes a track that an earlier provisional answer, which did not receive, muted.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void processLocalAnswerRemovals(SessionDescription localAnswer) {
        var offer = (pendingRemote != null ? pendingRemote : currentRemote).sdp();
        for (var section : localAnswer.media()) {
            var mid = section.mid().orElse(null);
            if (mid == null || section.media().equals("application")) {
                continue;
            }
            var transceiver = transceiverByMid(mid);
            if (transceiver == null) {
                continue;
            }
            if (!section.isRejected() && localAnswer.direction(section).receives()) {
                var offered = offer.mediaByMid(mid);
                if (offered.isPresent() && !offered.get().isRejected() && offer.direction(offered.get()).sends()) {
                    transceiver.receiver().track().expectMedia(true);
                }
                continue;
            }
            if (!transceiver.receiving) {
                continue;
            }
            transceiver.receiver().track().expectMedia(false);
            transceiver.receiving = false;
            associateRemoteStreams(transceiver, List.of());
            transceiver.receiver().track().mute();
        }
    }

    /// Records what a provisional answer negotiated on each transceiver it accepts: the current direction, whether it
    /// ever sent, and its negotiated section, and makes every sender's last `getParameters()` result stale, as the
    /// webrtc-pc "set the description" steps do for an answer or a pranswer alike; only a final answer stops the
    /// transceivers it rejects.
    ///
    /// @param weAnswered whether the provisional answer is the local one
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void applyProvisionalAnswer(Negotiated result, SessionDescription pranswer, boolean weAnswered) {
        var sections = byMid(pranswer);
        var negotiatedMedia = new IdentityHashMap<RtpTransceiver, Negotiated.Media>();
        result.media().forEach(media -> negotiatedMedia.putIfAbsent(media.transceiver(), media));
        for (var transceiver : connection.transceiverList()) {
            transceiver.sender().forgetReturnedParameters();
            var section = transceiver.mid == null ? null : sections.get(transceiver.mid);
            if (section == null || section.isRejected() || transceiver.stopping || transceiver.stopped) {
                continue;
            }
            var direction = pranswer.direction(section);
            var local = weAnswered ? direction : direction.reverse();
            transceiver.currentDirection = TransceiverDirection.of(local.sends(), local.receives());
            transceiver.hasEverSent |= local.sends();
            var media = negotiatedMedia.get(transceiver);
            if (media != null) {
                transceiver.negotiated = media;
            }
        }
    }

    /// Updates the transceivers after a final answer: current directions, stopped transceivers, data section, and
    /// makes every sender's last `getParameters()` result stale, since the send codecs it listed may have changed.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void finishNegotiation(Negotiated result) {
        negotiated = result;
        provisional = null;
        stable = null;
        var answer = currentLocal.type() == JsepType.ANSWER ? currentLocal.sdp() : currentRemote.sdp();
        var weAnswered = currentLocal.type() == JsepType.ANSWER;
        var removed = new ArrayList<RtpTransceiver>();
        var sections = byMid(answer);
        var negotiatedMedia = new IdentityHashMap<RtpTransceiver, Negotiated.Media>();
        result.media().forEach(media -> negotiatedMedia.putIfAbsent(media.transceiver(), media));
        for (var transceiver : connection.transceiverList()) {
            transceiver.sender().forgetReturnedParameters();
            if (transceiver.mid == null) {
                continue;
            }
            var section = Optional.ofNullable(sections.get(transceiver.mid));
            if (section.isEmpty() || section.get().isRejected()) {
                if (transceiver.stopping || section.isPresent()) {
                    transceiver.stopped = true;
                    transceiver.stopping = false;
                    transceiver.currentDirection = null;
                    transceiver.sender().stop();
                    transceiver.receiver().track().end();
                    removed.add(transceiver);
                }
                continue;
            }
            var direction = answer.direction(section.get());
            var local = weAnswered ? direction : direction.reverse();
            transceiver.currentDirection = TransceiverDirection.of(local.sends(), local.receives());
            transceiver.hasEverSent |= local.sends();
            var media = negotiatedMedia.get(transceiver);
            if (media != null) {
                transceiver.negotiated = media;
                if (media.direction().sends()) {
                    transceiver.sender().retainNegotiatedLayers(media.sendLayers(), media.sendRestrictions(),
                            mediaCodecs(media.codecs()));
                }
                if (!media.codecs().isEmpty()) {
                    transceiver.sender().dropUnnegotiatedCodecs(media.codecs().stream()
                            .map(Negotiated.CodecEntry::codec).toList());
                }
            }
        }
        for (var transceiver : removed) {
            connection.removeTransceiver(transceiver);
        }
        if (result.data().isEmpty()) {
            var dataSection = answer.media().stream().filter(section -> section.media().equals("application"))
                    .findFirst();
            if (dataSection.isPresent() && dataSection.get().isRejected()) {
                // The rejection closes every channel, so none asks for a data section until the next one is created
                dataMid = null;
                dataRequested = false;
            }
        }
    }

    /// Stops the transceiver of every section a remote offer or provisional answer rejects, as the W3C "set the
    /// session description" does for a remote description of any type: the transceiver is stopped, has no current
    /// direction, stops sending and ends its receiver's track, before the signaling state changes and the track
    /// events run. It stays among the transceivers until the negotiation returns to `STABLE`, and a rollback does
    /// not restart it. The sections are queued for [#takeRemotelyStopped()], so the connection stops their media
    /// outside its lock.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void stopRejected(SessionDescription remote) {
        for (var section : remote.media()) {
            var mid = section.mid().orElse(null);
            if (mid == null || !section.isRejected() || section.media().equals("application")) {
                continue;
            }
            var transceiver = transceiverByMid(mid);
            if (transceiver == null || transceiver.stopped) {
                continue;
            }
            transceiver.stopped = true;
            transceiver.stopping = false;
            transceiver.currentDirection = null;
            transceiver.sender().stop();
            transceiver.receiver().track().end();
            remotelyStopped.add(mid);
        }
    }

    /// {@return the identification tags of the sections whose transceivers the remote descriptions applied since the
    /// last call stopped, whose media the connection stops; clears them}
    List<String> takeRemotelyStopped() {
        var result = List.copyOf(remotelyStopped);
        remotelyStopped.clear();
        return result;
    }

    /// Rolls back the pending local offer, the implicit rollback a remote offer applied in
    /// [SignalingState#HAVE_LOCAL_OFFER] starts with, so the connection publishes what the rollback changed before the
    /// offer is applied, as the chained rollback of webrtc-pc completes before the offer is set.
    ///
    /// @throws InvalidStateException if no local offer is pending
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    void rollbackLocalOffer() {
        if (state != SignalingState.HAVE_LOCAL_OFFER) {
            throw new InvalidStateException("no local offer to roll back in state " + state);
        }
        rollback();
    }

    /// Rolls back the pending offer, local or remote, for a rollback applied through either method.
    ///
    /// @throws InvalidStateException if no offer is pending: the state is `STABLE` or a provisional answer is applied
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void rollbackOffer() {
        if (state != SignalingState.HAVE_LOCAL_OFFER && state != SignalingState.HAVE_REMOTE_OFFER) {
            throw new InvalidStateException("no offer to roll back in state " + state);
        }
        rollback();
    }

    /// Restores the state captured when the connection last left `STABLE`.
    ///
    /// A transceiver created since then is stopped and removed, and its receiver track ended, only when applying the
    /// rolled-back remote offer created it and `addTrack` never attached a track to it; any other one, such as a
    /// transceiver the application added with `addTransceiver` while the offer was pending, stays with no media
    /// section, so that negotiation can offer it again, as the webrtc-pc rollback steps have it. A transceiver `stop()`
    /// left stopping that the rollback leaves with no section has no section left to reject, so it is stopped, and
    /// leaves the transceivers when the next local description is applied.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void rollback() {
        var snapshot = stable;
        if (snapshot != null) {
            for (var transceiver : List.copyOf(connection.transceiverList())) {
                restoreStable(transceiver, snapshot.fields().get(transceiver));
            }
            for (var transceiver : connection.transceiverList()) {
                // stop() leaves a transceiver whose section the pending offer gave it stopping; with that section
                // rolled back there is nothing left to reject, so it stops at once, as stop() does for one with none
                if (transceiver.stopping && transceiver.mid == null) {
                    transceiver.stopped = true;
                }
            }
            dataMid = snapshot.dataMid();
            localIce = snapshot.localIce();
            pinnedIce = snapshot.pinnedIce();
            payloadTypes = new HashMap<>(snapshot.payloadTypes());
            extensionIds = new HashMap<>(snapshot.extensionIds());
            localTransportOf = new HashMap<>(snapshot.localTransportOf());
            restoreGathering(snapshot);
            discardNewTransports(snapshot);
        }
        pendingLocal = null;
        pendingRemote = null;
        provisional = null;
        stable = null;
        setState(SignalingState.STABLE);
    }

    /// Gives `transceiver` back what it held when the connection last left `STABLE`, as [#rollback()] does for each
    /// transceiver: one created since then is stopped and removed, or loses its section, as the rollback describes.
    ///
    /// @param fields what [#snapshot()] captured for `transceiver`, or `null` when it was created since
    private void restoreStable(RtpTransceiver transceiver, Object[] fields) {
        if (fields == null) {
            if (!transceiver.createdByRemote || transceiver.usedByAddTrack) {
                transceiver.mid = null;
                transceiver.mLineIndex = -1;
                transceiver.createdByRemote = false;
                if (transceiver.receiving) {
                    transceiver.receiving = false;
                    associateRemoteStreams(transceiver, List.of());
                    transceiver.receiver().track().mute();
                }
            } else {
                // Stopped before it is removed, as the rollback steps of webrtc-pc have it, so the handle
                // the track event gave the application reads as stopped and refuses further use
                transceiver.stopped = true;
                transceiver.stopping = false;
                transceiver.currentDirection = null;
                transceiver.mid = null;
                transceiver.mLineIndex = -1;
                transceiver.sender().stop();
                connection.removeTransceiver(transceiver);
                transceiver.receiver().track().end();
            }
            return;
        }
        transceiver.mid = (String) fields[0];
        transceiver.mLineIndex = (int) fields[1];
        var wasReceiving = (boolean) fields[2];
        if (transceiver.receiving && !wasReceiving) {
            transceiver.receiver().track().mute();
        }
        transceiver.receiving = wasReceiving;
        @SuppressWarnings("unchecked")
        var streams = (List<String>) fields[3];
        associateRemoteStreams(transceiver, streams);
        transceiver.sender().restoreLayerState((RtpSender.LayerState) fields[4]);
        if (wasReceiving) {
            transceiver.receiver().track().expectMedia(true);
        }
    }

    /// {@return what a rollback restores now}
    private Snapshot snapshot() {
        var fields = new IdentityHashMap<RtpTransceiver, Object[]>();
        for (var transceiver : connection.transceiverList()) {
            fields.put(transceiver, new Object[]{transceiver.mid, transceiver.mLineIndex, transceiver.receiving,
                    transceiver.remoteStreams, transceiver.sender().layerState()});
        }
        var candidates = new LinkedHashMap<String, List<String>>();
        localCandidates.forEach((transport, list) -> candidates.put(transport, List.copyOf(list)));
        return new Snapshot(List.copyOf(connection.transceiverList()), fields, dataMid, localIce, pinnedIce,
                Map.copyOf(payloadTypes), Map.copyOf(extensionIds), Map.copyOf(localTransportOf),
                Map.copyOf(gathering), candidates, Set.copyOf(localComplete), iceRestartRequested,
                iceCredentialsToReplace);
    }

    /// Cancels the ICE restart of a rolled-back local offer, as RFC 9429 section 4.1.10.2 has a rollback discard
    /// what the abandoned description allocated: every transport that gathers with other credentials than before the
    /// offer goes back to the previous generation, its candidates and end of candidates return to the local
    /// description, and a restart [#requestIceRestart()] asked for stands again. A restart asked for that the offer
    /// did not carry out, such as one requested while the offer was pending, stands too, against the restored
    /// credentials: the webrtc-pc rollback never clears a request.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void restoreGathering(Snapshot snapshot) {
        for (var entry : Map.copyOf(gathering).entrySet()) {
            var transport = entry.getKey();
            var previous = snapshot.gathering().get(transport);
            if (previous == null || previous.equals(entry.getValue())) {
                continue;
            }
            gathering.put(transport, previous);
            localCandidates.remove(transport);
            var candidates = snapshot.localCandidates().get(transport);
            if (candidates != null) {
                localCandidates.put(transport, new ArrayList<>(candidates));
            }
            if (snapshot.localComplete().contains(transport)) {
                localComplete.add(transport);
            } else {
                localComplete.remove(transport);
            }
            connection.backend().cancelIceRestart(transport, previous);
        }
        if (iceRestartRequested) {
            iceCredentialsToReplace = localIce;
        } else {
            iceRestartRequested = snapshot.iceRestartRequested();
            iceCredentialsToReplace = snapshot.iceCredentialsToReplace();
        }
    }

    /// Drops every transport a rolled-back local offer started, which no description applied before it and no
    /// restored section uses, as RFC 9429 section 4.1.10.2 has a rollback discard what the abandoned description
    /// allocated: its candidates and end of candidates are forgotten and [#takeDiscardedTransports()] hands it to the
    /// connection, which closes its ICE agent and DTLS association.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    private void discardNewTransports(Snapshot snapshot) {
        var kept = new HashSet<>(localTransportOf.values());
        if (negotiated != null) {
            negotiated.transports().forEach(transport -> kept.add(transport.id()));
        }
        for (var transport : List.copyOf(gathering.keySet())) {
            if (snapshot.gathering().containsKey(transport) || kept.contains(transport)) {
                continue;
            }
            gathering.remove(transport);
            localCandidates.remove(transport);
            localComplete.remove(transport);
            discardedTransports.add(transport);
        }
    }

    /// {@return the transports a rollback dropped since the last call, which the connection must close}
    List<String> takeDiscardedTransports() {
        var result = List.copyOf(discardedTransports);
        discardedTransports.clear();
        return result;
    }

    /// {@return whether `transportId` gathers for a section of the pending or current local description}
    boolean gathers(String transportId) {
        return gathering.containsKey(transportId);
    }

    /// Changes the signaling state and raises the event.
    private void setState(SignalingState newState) {
        if (state != newState) {
            state = newState;
            connection.signalingStateChanged(newState);
        }
    }

    /// {@return the transport each section of a local offer gathers on: the negotiated BUNDLE transport for a section
    /// of the negotiated group or one the offer adds to it, the first section of the offered group for a
    /// `bundle-only` section, or its own}
    ///
    /// An offer that keeps no section of the negotiated group offers a new group, as [#createOffer] writes it: its
    /// tagged section runs on a transport of its own, which the answer runs the group on.
    private Map<String, String> proposeLocalTransports(SessionDescription offer) {
        var result = new HashMap<String, String>();
        var bundle = negotiatedBundle();
        var kept = bundle.stream().anyMatch(mid -> offer.mediaByMid(mid).filter(section -> !section.isRejected())
                .isPresent());
        var bundleTransport = !kept ? null
                : Optional.ofNullable(localTransportOf.get(bundle.getFirst())).orElse(bundle.getFirst());
        var group = offer.bundleGroups().stream().findFirst().map(SdpAttribute.Group::mids).orElse(List.of());
        String tag = null;
        for (var section : offer.media()) {
            var mid = section.mid().orElse(null);
            if (mid == null) {
                continue;
            }
            if (bundleTransport != null && (bundle.contains(mid)
                    || group.contains(mid) && !section.isRejected() && isAdded(mid))) {
                result.put(mid, bundleTransport);
            } else if (section.port() == 0 && section.hasAttribute("bundle-only") && tag != null) {
                result.put(mid, tag);
            } else if (!section.isRejected()) {
                result.put(mid, mid);
            }
            if (tag == null && group.contains(mid) && !section.isRejected()) {
                tag = bundleTransport == null ? mid : bundleTransport;
            }
        }
        return result;
    }

    /// {@return whether the section `mid` is new to the current local description, a section a local offer adds}
    private boolean isAdded(String mid) {
        return currentLocal == null || currentLocal.sdp().mediaByMid(mid).filter(section -> !section.isRejected())
                .isEmpty();
    }

    /// Starts gathering on every local transport not yet gathering, on every transport after an ICE restart, and on
    /// every transport an answer restarted alone.
    private void startGathering(boolean restart) {
        for (var transport : new LinkedHashSet<>(localTransportOf.values())) {
            var current = gathering.get(transport);
            var credentials = localCredentials(transport);
            var restarted = restart || current != null && !current.equals(credentials);
            if (current == null || restarted) {
                gathering.put(transport, credentials);
                if (restarted) {
                    localCandidates.remove(transport);
                    localComplete.remove(transport);
                }
                if (connection.backend().startGathering(transport, credentials)) {
                    connection.gatheringStarted(transport);
                }
            }
        }
        connection.backend().discardCandidatePool();
    }

    /// {@return the sections of the most recent answer that both current descriptions keep, by identification tag}
    private Map<String, Answered> answeredSections() {
        if (currentLocal == null || currentRemote == null) {
            return Map.of();
        }
        var answer = currentLocal.type() == JsepType.ANSWER ? currentLocal.sdp() : currentRemote.sdp();
        var offer = currentLocal.type() == JsepType.ANSWER ? currentRemote.sdp() : currentLocal.sdp();
        var offered = new HashSet<String>();
        offer.media().stream().filter(section -> !section.isRejected())
                .forEach(section -> section.mid().ifPresent(offered::add));
        var result = new HashMap<String, Answered>();
        for (var section : answer.media()) {
            section.mid().filter(mid -> !section.isRejected() && offered.contains(mid))
                    .ifPresent(mid -> result.put(mid, new Answered(answer, section)));
        }
        return result;
    }

    /// {@return the identification tags of the BUNDLE group the current answer accepted, the tagged one first}
    private List<String> negotiatedBundle() {
        if (currentLocal == null || currentRemote == null) {
            return List.of();
        }
        var answer = currentLocal.type() == JsepType.ANSWER ? currentLocal.sdp() : currentRemote.sdp();
        return answer.bundleGroups().stream().findFirst().map(SdpAttribute.Group::mids).orElse(List.of());
    }


    /// {@return the transport a BUNDLE group runs on: the transport the previous negotiation carried one of the
    /// group's sections on, so the group keeps its ICE agent and DTLS association when its tagged section moves, or
    /// a new one named after `tag` when none of them had one}
    ///
    /// RFC 9143 lets the tag move to another section of the group (the tagged one is stopped, rejected or recycled,
    /// or the peer lists another section first) without creating another transport: only an ICE restart or new DTLS
    /// parameters change the transport, and they run on the same one. A transport that also carries a section of
    /// the answer outside the group is never taken.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    private String bundleTransport(SessionDescription answer, List<String> group, String tag) {
        if (negotiated == null) {
            return tag;
        }
        for (var mid : group) {
            var previous = negotiated.transports().stream().filter(transport -> transport.mids().contains(mid))
                    .map(Negotiated.Transport::id).findFirst();
            if (previous.isPresent()) {
                var id = previous.get();
                var outside = !group.contains(id) && answer.mediaByMid(id).filter(section -> !section.isRejected())
                        .isPresent();
                return outside ? tag : id;
            }
        }
        return tag;
    }

    /// {@return the ICE role of this side: a full agent controls a lite peer and a lite agent is controlled by a
    /// full one, and otherwise, when both are full or both are lite, the offerer controls}
    ///
    /// The first answer decides the role, and it stays across ICE restarts unless one of the agents changes between
    /// full and lite, as RFC 8445 section 6.1.1 requires; the offerer of a restart does not take control.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    static IceRole iceRole(boolean localLite, boolean remoteLite, boolean localIsOfferer) {
        if (localLite != remoteLite) {
            return localLite ? IceRole.CONTROLLED : IceRole.CONTROLLING;
        }
        return localIsOfferer ? IceRole.CONTROLLING : IceRole.CONTROLLED;
    }

    /// Fails, changing nothing, for a remote answer that follows a provisional answer and names another DTLS peer
    /// on a transport, by its fingerprints or `a=tls-id`, without giving that transport other ICE credentials: the
    /// DTLS association must be torn down, and RFC 9429 section 5.11 makes that an error unless the answer of
    /// another peer, as sequential forking produces, comes with its own ICE credentials.
    ///
    /// @throws OperationErrorException if a transport changes its DTLS peer and keeps its ICE credentials
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html#section-5.11 RFC 9429 section 5.11: Applying an Answer
    private void checkForkedAnswer(SessionDescription remote) {
        for (var transport : provisional.transports()) {
            for (var mid : transport.mids()) {
                var section = remote.mediaByMid(mid).filter(candidate -> !candidate.isRejected());
                if (section.isEmpty()) {
                    continue;
                }
                var carrier = transportSection(remote, section.get());
                var tlsId = remote.attribute(carrier, SdpAttribute.TlsId.class).map(SdpAttribute.TlsId::id);
                var ufrag = remote.attribute(carrier, SdpAttribute.IceUfrag.class).map(SdpAttribute.IceUfrag::ufrag);
                var pwd = remote.attribute(carrier, SdpAttribute.IcePwd.class).map(SdpAttribute.IcePwd::password);
                var otherPeer = !new HashSet<>(transport.remoteFingerprints()).equals(fingerprintSet(remote, carrier))
                        || transport.remoteTlsId().isPresent() && tlsId.isPresent()
                        && !transport.remoteTlsId().equals(tlsId);
                if (otherPeer && ufrag.isPresent() && pwd.isPresent() && transport.remote()
                        .equals(new Negotiated.IceCredentials(ufrag.get(), pwd.get()))) {
                    throw new OperationErrorException("the answer changes the DTLS fingerprint or a=tls-id of a=mid:"
                            + mid + " after the provisional answer without new ICE credentials");
                }
                break;
            }
        }
    }

    /// Fails, changing nothing, for a remote answer that accepts a section outside the BUNDLE group when the local
    /// offer gave the section the ICE credentials of a transport that the group, or another section outside it, also
    /// runs on.
    ///
    /// A section runs on the transport whose credentials the offer announced for it (RFC 8839 section 5.4), and one
    /// ICE agent cannot check connectivity with two sets of remote credentials. A max-compat offer gives a section it
    /// adds to the negotiated group the group's transport, so an answer that moves the section out of the group (RFC
    /// 9143 section 7.3.2) leaves it no transport of its own until a new offer gives it one.
    ///
    /// @throws InvalidAccessException if two transports of the answer would run on one local transport
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    private void checkAnsweredTransports(SessionDescription answer) {
        var bundle = answer.bundleGroups().stream().findFirst();
        var tag = bundle.flatMap(value -> bundleTag(answer, value));
        var group = tag.isEmpty() ? List.<String>of() : bundle.get().mids();
        var owners = new HashMap<String, String>();
        tag.map(offeredTransportOf::get).ifPresent(transport -> owners.put(transport, tag.get()));
        for (var section : answer.media()) {
            var mid = section.mid().orElse(null);
            if (mid == null || section.isRejected() || group.contains(mid)) {
                continue;
            }
            var transport = offeredTransportOf.getOrDefault(mid, mid);
            var owner = owners.putIfAbsent(transport, mid);
            if (owner != null) {
                throw new InvalidAccessException("the answer runs a=mid:" + mid + " apart from a=mid:" + owner
                        + ", but the offer gave both the ICE credentials of one transport");
            }
        }
    }

    /// Computes what an offer and its answer negotiated.
    ///
    /// A transport restarts DTLS when its role, the peer's fingerprints or the peer's `a=tls-id` differ from what
    /// runs, or when a peer without `a=tls-id` carries it on another section with new ICE credentials or candidate
    /// addresses: what runs is what the applied provisional answer negotiated while there is one, else the last
    /// negotiation.
    private Negotiated negotiate(SessionDescription offer, SessionDescription answer, boolean localIsOfferer) {
        var local = localIsOfferer ? offer : answer;
        var remote = localIsOfferer ? answer : offer;
        var bundle = answer.bundleGroups().stream().findFirst();
        var tag = bundle.flatMap(value -> bundleTag(answer, value));
        var group = tag.isEmpty() ? List.<String>of() : bundle.get().mids();
        // the offerer runs the group on the transport whose credentials its offer gave the tagged section (RFC 8839
        // section 5.4), also when the answer tags a section the negotiated group did not have
        var bundleTransport = tag.map(value -> localIsOfferer && offeredTransportOf.containsKey(value)
                ? offeredTransportOf.get(value) : bundleTransport(answer, group, value)).orElse(null);
        var remoteLite = remote.attribute(SdpAttribute.IceLite.class).isPresent();
        var localLite = connection.configuration().iceLite();
        // RFC 8445 section 6.1.1: the roles are redetermined only when an agent changes between full and lite, which
        // takes an ICE restart; otherwise both agents keep theirs across restarts, and a conflict with a peer that
        // takes the role of the restart's offerer anyway is settled by the tie-breakers of section 7.3.1.1
        if (iceRole == null || localLite != localLiteOfRole || remoteLite != remoteLiteOfRole) {
            iceRole = iceRole(localLite, remoteLite, localIsOfferer);
            localLiteOfRole = localLite;
            remoteLiteOfRole = remoteLite;
        }
        var transportOf = new LinkedHashMap<String, String>();
        var closed = new ArrayList<String>();
        var media = new ArrayList<Negotiated.Media>();
        Negotiated.Data data = null;
        var dataRejected = false;
        for (var index = 0; index < answer.media().size(); index++) {
            var answerSection = answer.media().get(index);
            var mid = answerSection.mid().orElse(null);
            if (mid == null) {
                continue;
            }
            if (answerSection.isRejected()) {
                closed.add(mid);
                dataRejected |= answerSection.media().equals("application");
                continue;
            }
            if (answerSection.media().equals("application") && data != null) {
                // one SCTP association per connection: an answer accepts one data section
                continue;
            }
            var transportId = group.contains(mid) ? bundleTransport
                    : localIsOfferer ? offeredTransportOf.getOrDefault(mid, mid) : mid;
            transportOf.put(mid, transportId);
            var localSection = local.media().get(index);
            var remoteSection = remote.media().get(index);
            if (answerSection.media().equals("application")) {
                var remotePort = remoteSctpPort(remoteSection);
                var remoteMax = remoteSection.attribute(SdpAttribute.MaxMessageSize.class)
                        .map(attribute -> OptionalLong.of(attribute.size())).orElseGet(OptionalLong::empty);
                var sctp = connection.configuration().dataChannels();
                data = new Negotiated.Data(mid, transportId, sctp.localPort(), remotePort, sctp.maxMessageSize(),
                        remoteMax);
                dataMid = mid;
                continue;
            }
            var transceiver = transceiverByMid(mid);
            if (transceiver == null) {
                continue;
            }
            media.add(negotiateMedia(transceiver, mid, transportId, local, localSection, remote, remoteSection,
                    answerSection, localIsOfferer));
        }
        var running = provisional != null ? provisional : negotiated;
        var transports = new ArrayList<Negotiated.Transport>();
        // Indexed once: a lookup by tag for every transport and section would make an unbundled description of many
        // sections cost the cube of their number
        var remoteByMid = byMid(remote);
        var localByMid = byMid(local);
        var midsOf = new LinkedHashMap<String, List<String>>();
        transportOf.forEach((mid, transportId) -> midsOf.computeIfAbsent(transportId, ignored -> new ArrayList<>())
                .add(mid));
        localTransportOf.keySet().removeIf(mid -> !transportOf.containsKey(mid));
        for (var transportId : midsOf.keySet()) {
            var carrier = transportId.equals(bundleTransport) ? tag.get() : midsOf.get(transportId).getFirst();
            var tagged = transportSection(remote, Optional.ofNullable(remoteByMid.get(carrier)).orElseThrow(
                    () -> new OperationErrorException("the remote description lacks a=mid:" + carrier)));
            var localTagged = transportSection(local, Optional.ofNullable(localByMid.get(carrier)).orElseThrow(
                    () -> new OperationErrorException("the local description lacks a=mid:" + carrier)));
            var remoteIce = new Negotiated.IceCredentials(
                    remote.attribute(tagged, SdpAttribute.IceUfrag.class).map(SdpAttribute.IceUfrag::ufrag)
                            .orElseThrow(() -> new OperationErrorException(
                                    "the remote transport a=mid:" + carrier + " lacks a=ice-ufrag")),
                    remote.attribute(tagged, SdpAttribute.IcePwd.class).map(SdpAttribute.IcePwd::password)
                            .orElseThrow(() -> new OperationErrorException(
                                    "the remote transport a=mid:" + carrier + " lacks a=ice-pwd")));
            var candidates = new LinkedHashSet<String>();
            var complete = false;
            // The other bundled sections of an offer carry the candidates of the transports the offerer runs them on
            // until the answer accepts BUNDLE, which the offerer then closes (RFC 9143 section 7.2, RFC 9429 section
            // 3.5.1); every section of an answer that accepts BUNDLE describes the group's one transport
            var candidateMids = !localIsOfferer && transportId.equals(bundleTransport)
                    ? List.of(tagged.mid().orElse(carrier)) : List.copyOf(midsOf.get(transportId));
            for (var mid : candidateMids) {
                var section = Optional.ofNullable(remoteByMid.get(mid)).orElseThrow(
                        () -> new OperationErrorException("the remote description lacks a=mid:" + mid));
                candidates.addAll(section.attributes("candidate"));
                var generation = remoteGeneration(mid, remote, section);
                if (generation != null) {
                    candidates.addAll(generation.candidates);
                }
                // RFC 8840 section 8.1: a session-level a=end-of-candidates applies to every section
                complete |= remote.attribute(section, "end-of-candidates").isPresent()
                        || (generation != null && generation.complete);
            }
            // a peer that does not trickle put every candidate in its description (RFC 8838 section 4), so the
            // description is the end of them even when it leaves out a=end-of-candidates, as many such peers do
            complete |= !trickles(remote, tagged);
            var fingerprints = new ArrayList<>(tagged.attributes(SdpAttribute.Fingerprint.class));
            if (fingerprints.isEmpty()) {
                fingerprints.addAll(remote.attributes(SdpAttribute.Fingerprint.class));
            }
            var localSetup = local.attribute(localTagged, SdpAttribute.Setup.class).map(SdpAttribute.Setup::role)
                    .orElse(SetupRole.ACTPASS);
            var remoteSetup = remote.attribute(tagged, SdpAttribute.Setup.class).map(SdpAttribute.Setup::role)
                    .orElse(SetupRole.ACTIVE);
            var role = localIsOfferer
                    ? remoteSetup == SetupRole.PASSIVE ? DtlsRole.CLIENT : DtlsRole.SERVER
                    : localSetup == SetupRole.PASSIVE ? DtlsRole.SERVER : DtlsRole.CLIENT;
            var remoteTlsId = remote.attribute(tagged, SdpAttribute.TlsId.class).map(SdpAttribute.TlsId::id);
            var previous = running == null ? Optional.<Negotiated.Transport>empty() : running.transports()
                    .stream().filter(candidate -> candidate.id().equals(transportId)).findFirst();
            // RFC 8842 section 4: a peer without a=tls-id signals a new association by changing its transport
            // parameters; a peer that moves the group to another section, with new ICE credentials or with none of
            // the candidate addresses it signaled before, runs the group on a new transport of its own, as browsers
            // do when another section takes the BUNDLE tag over (a new one, or the next one of the group when the
            // tagged section is rejected), while a plain ICE restart keeps the section and the association
            var remoteCarrier = tagged.mid().orElse(carrier);
            var remoteMoved = previous.isPresent() && remoteTlsId.isEmpty()
                    && !previous.get().remoteCarrier().equals(remoteCarrier)
                    && (!previous.get().remote().equals(remoteIce)
                    || movedCandidates(previous.get().remoteCandidates(), candidates, tagged));
            var dtlsRestart = previous.isPresent() && (previous.get().dtlsRole() != role
                    || !new HashSet<>(previous.get().remoteFingerprints()).equals(new HashSet<>(fingerprints))
                    || (previous.get().remoteTlsId().isPresent() && remoteTlsId.isPresent()
                    && !previous.get().remoteTlsId().equals(remoteTlsId))
                    || remoteMoved);
            if (dtlsRole == null || dtlsRestart) {
                dtlsRole = role;
            }
            // a local description without the line, as the answer to an offer without one is, keeps the transport's
            // value, which a new association replaces
            var localTlsId = local.attribute(localTagged, SdpAttribute.TlsId.class).map(SdpAttribute.TlsId::id)
                    .orElseGet(() -> previous.filter(ignored -> !dtlsRestart).map(Negotiated.Transport::localTlsId)
                            .orElseGet(() -> randomToken(TLS_ID_LENGTH)));
            var mids = List.copyOf(midsOf.get(transportId));
            transports.add(new Negotiated.Transport(transportId, mids, remoteCarrier, localCredentials(transportId),
                    remoteIce, remoteLite,
                    candidateMids, List.copyOf(candidates), complete, fingerprints, role, iceRole, localTlsId,
                    remoteTlsId,
                    dtlsRestart,
                    remoteMoved,
                    remote.attribute(tagged, SdpAttribute.IcePacing.class)
                            .filter(pacing -> pacing.milliseconds() > 0)
                            .map(pacing -> Duration.ofMillis(pacing.milliseconds()))));
            for (var mid : mids) {
                localTransportOf.put(mid, transportId);
            }
        }
        gathering.keySet().removeIf(transport -> !midsOf.containsKey(transport));
        return new Negotiated(localIsOfferer, transports, media, Optional.ofNullable(data), closed,
                data == null && dataRejected);
    }

    /// {@return whether a peer's candidates moved away from the addresses it signaled before: it signaled some, and
    /// now signals others, none of them at an address and port it signaled before, or none at all with `tagged` on
    /// the port 9 placeholder of a transport that has no candidate yet}
    ///
    /// A peer that keeps its transport gives the section that takes the BUNDLE tag over the address the group
    /// already runs on (RFC 9143 section 7.5), and its candidates with it.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc8840.html RFC 8840: A Session Initiation Protocol (SIP) Usage for Incremental Provisioning of Candidates for the Interactive Connectivity Establishment (Trickle ICE)
    private static boolean movedCandidates(List<String> previous, Collection<String> current,
                                           MediaDescription tagged) {
        var before = candidateEndpoints(previous);
        if (before.isEmpty()) {
            return false;
        }
        var after = candidateEndpoints(current);
        return after.isEmpty() ? tagged.port() == 9 : Collections.disjoint(before, after);
    }

    /// {@return the addresses and ports of the parseable candidates among `candidates`}
    private static Set<String> candidateEndpoints(Collection<String> candidates) {
        var endpoints = new HashSet<String>();
        for (var text : candidates) {
            try {
                var candidate = IceCandidate.parse(text);
                endpoints.add(candidate.address() + " " + candidate.port());
            } catch (IllegalArgumentException exception) {
                // an unreadable candidate names no address
            }
        }
        return endpoints;
    }

    /// {@return the feedback of an answered codec that the offer also listed for its payload type}
    ///
    /// RFC 4585 section 4.2 lets an answer only keep or remove the feedback of the offer, so a mechanism the answer
    /// adds was never agreed to and is not used.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
    private static List<RtcpFeedback> offeredFeedback(List<Negotiated.CodecEntry> offered,
                                                      Negotiated.CodecEntry answered) {
        var offer = offered.stream().filter(entry -> entry.payloadType() == answered.payloadType()).findFirst();
        return offer.map(entry -> answered.feedback().stream().filter(entry.feedback()::contains).toList())
                .orElse(List.of());
    }

    /// Computes what one RTP section negotiated.
    private Negotiated.Media negotiateMedia(RtpTransceiver transceiver, String mid, String transportId,
                                            SessionDescription local, MediaDescription localSection,
                                            SessionDescription remote, MediaDescription remoteSection,
                                            MediaDescription answerSection, boolean localIsOfferer) {
        var answerDirection = (localIsOfferer ? remote : local).direction(answerSection);
        var localDirection = localIsOfferer ? answerDirection.reverse() : answerDirection;
        var direction = TransceiverDirection.of(localDirection.sends(), localDirection.receives());
        var answerCodecs = remoteCodecs(answerSection);
        // Each negotiated codec carries the remote side's a=fmtp: its receive preferences, which bound what Parley
        // sends, and its sender properties, which describe what Parley receives. An answer that writes no a=fmtp for
        // a payload type of the offer states nothing of its own, so the offer's parameters stand.
        var remoteSectionCodecs = remoteCodecs(remoteSection);
        var offeredCodecs = localIsOfferer ? remoteCodecs(localSection) : List.<Negotiated.CodecEntry>of();
        var codecs = new ArrayList<Negotiated.CodecEntry>();
        var red = OptionalInt.empty();
        var ulpfec = OptionalInt.empty();
        Negotiated.Flexfec flexfec = null;
        var telephoneEvents = new ArrayList<Negotiated.CodecEntry>();
        var formats = new ArrayList<Negotiated.CodecEntry>();
        for (var entry : answerCodecs) {
            var subtype = CodecCatalog.subtype(entry.codec());
            var format = entry;
            switch (subtype) {
                case CodecCatalog.RTX -> {
                }
                case CodecCatalog.RED -> red = OptionalInt.of(entry.payloadType());
                case CodecCatalog.ULPFEC -> ulpfec = OptionalInt.of(entry.payloadType());
                case CodecCatalog.FLEXFEC, CodecCatalog.FLEXFEC_03 -> {
                    if (flexfec == null) {
                        flexfec = new Negotiated.Flexfec(entry.payloadType(),
                                subtype.equals(CodecCatalog.FLEXFEC_03));
                    }
                }
                case CodecCatalog.TELEPHONE_EVENT -> {
                    // The remote side's event list bounds what Parley sends (RFC 4733 section 2.5.1.1), so the entry
                    // takes the remote a=fmtp even when the answer is Parley's own
                    format = new Negotiated.CodecEntry(entry.payloadType(),
                            negotiatedCodec(entry.payloadType(), remoteSectionCodecs, offeredCodecs)
                                    .orElse(entry.codec()),
                            entry.feedback(), entry.rtxPayloadType());
                    telephoneEvents.add(format);
                }
                default -> {
                    format = new Negotiated.CodecEntry(entry.payloadType(),
                            negotiatedCodec(entry.payloadType(), remoteSectionCodecs, offeredCodecs)
                                    .orElse(entry.codec()),
                            localIsOfferer ? offeredFeedback(offeredCodecs, entry) : entry.feedback(),
                            rtxFor(answerCodecs, entry.payloadType()));
                    codecs.add(format);
                }
            }
            formats.add(format);
        }
        var extensions = new LinkedHashMap<Integer, URI>();
        var extensionDirections = new LinkedHashMap<URI, TransceiverDirection>();
        for (var extmap : extmaps(localIsOfferer ? remote : local, answerSection)) {
            // An extension an answer leaves on an extended-range id cannot be used (RFC 8285 section 7)
            if (!isValidExtensionId(extmap.id())) {
                continue;
            }
            extensions.put(extmap.id(), extmap.uri());
            var answered = extmap.direction().orElse(MediaDirection.SENDRECV);
            var mine = localIsOfferer ? answered.reverse() : answered;
            extensionDirections.putIfAbsent(extmap.uri(), TransceiverDirection.of(mine.sends(), mine.receives()));
        }
        var sendLayers = new ArrayList<Negotiated.SendLayer>();
        var sendRestrictions = new HashMap<String, SdpAttribute.Rid>();
        if (direction.sends()) {
            var layers = transceiver.sender().layers();
            var localSimulcast = simulcast(localSection)
                    .map(SdpAttribute.Simulcast::send).orElse(List.of());
            var remoteSimulcast = simulcast(remoteSection)
                    .map(SdpAttribute.Simulcast::receive).orElse(List.of());
            if (layers.size() > 1 && !localSimulcast.isEmpty() && !remoteSimulcast.isEmpty()) {
                var accepted = new HashSet<String>();
                remoteSimulcast.forEach(alternatives -> alternatives.forEach(stream -> accepted.add(stream.rid())));
                var sent = new HashSet<String>();
                localSimulcast.forEach(alternatives -> alternatives.forEach(stream -> sent.add(stream.rid())));
                var restrictions = recvRids(remoteSection);
                var mediaCodecs = mediaCodecs(codecs);
                for (var layer : layers) {
                    var rid = layer.rid().orElseThrow();
                    if (accepted.contains(rid) && sent.contains(rid)) {
                        var line = restrictions.get(rid);
                        var encoding = line == null ? Optional.<Encoding>empty()
                                : restrictedEncoding(layer.encoding(), line, mediaCodecs);
                        sendLayers.add(encoding.map(layer::withEncoding).orElse(layer));
                        if (encoding.isPresent()) {
                            sendRestrictions.put(rid, line);
                        }
                    }
                }
            } else {
                var first = layers.getFirst();
                sendLayers.add(new Negotiated.SendLayer(Optional.empty(), first.ssrc(), first.rtxSsrc(),
                        first.fecSsrc(), transceiver.sender().soleEncoding(first.encoding())));
            }
        }
        var receiveLayers = new ArrayList<Negotiated.ReceiveLayer>();
        if (direction.receives()) {
            var simulcast = receivedStreams(localSection, remoteSection, localIsOfferer);
            if (!simulcast.isEmpty()) {
                for (var stream : simulcast) {
                    var first = stream.getFirst();
                    receiveLayers.add(new Negotiated.ReceiveLayer(Optional.of(first.rid()), OptionalLong.empty(),
                            OptionalLong.empty(), OptionalLong.empty()));
                }
            } else {
                receiveLayers.add(remoteSsrcLayer(remoteSection));
            }
        }
        var remoteStreams = remoteStreams(remoteSection);
        var maxBitrate = payloadBitrate(remoteSection.bandwidths(), transceiver.kind())
                .or(() -> payloadBitrate(remote.bandwidths(), transceiver.kind()))
                .map(OptionalLong::of).orElse(OptionalLong.empty());
        // a=rtcp-rsize is an IDENTICAL attribute, which an RFC 9143 answer writes in the tagged section only
        var answerDescription = localIsOfferer ? remote : local;
        var reducedSize = answerSection.hasAttribute("rtcp-rsize")
                || transportSection(answerDescription, answerSection).hasAttribute("rtcp-rsize");
        var cryptex = hasCryptex(local, localSection) && hasCryptex(remote, remoteSection);
        var ccfb = hasCongestionControlFeedback(localSection) && hasCongestionControlFeedback(remoteSection);
        var allowMixed = local.attribute(localSection, SdpAttribute.ExtmapAllowMixed.class).isPresent()
                && remote.attribute(remoteSection, SdpAttribute.ExtmapAllowMixed.class).isPresent();
        var redRtx = red.isPresent() ? rtxFor(answerCodecs, red.getAsInt()) : OptionalInt.empty();
        var sendsRed = transceiver.kind() == MediaKind.AUDIO && red.isPresent() && !codecs.isEmpty()
                && listsBefore(remoteSection, red.getAsInt(), codecs.getFirst().payloadType());
        return new Negotiated.Media(transceiver, mid, transportId, transceiver.kind(), direction, codecs, red, redRtx,
                ulpfec, Optional.ofNullable(flexfec), telephoneEvents, formats, extensions, reducedSize, cname,
                sendLayers, receiveLayers, remoteStreams, maxBitrate, cryptex, ccfb, allowMixed, extensionDirections,
                sendsRed, receiveFormats(formats, localIsOfferer ? offeredCodecs : remoteCodecs(localSection)),
                trrInterval(remoteSection), rtcpBandwidth(remoteSection.bandwidths()).isPresent()
                        ? rtcpBandwidth(remoteSection.bandwidths()) : rtcpBandwidth(remote.bandwidths()),
                sendRestrictions);
    }

    /// {@return `formats` with the codec of each payload type the local section also lists, whose format parameters
    /// declare what this side receives}
    private static List<Negotiated.CodecEntry> receiveFormats(List<Negotiated.CodecEntry> formats,
                                                              List<Negotiated.CodecEntry> localCodecs) {
        var result = new ArrayList<Negotiated.CodecEntry>(formats.size());
        for (var format : formats) {
            var local = localCodecs.stream().filter(entry -> entry.payloadType() == format.payloadType()).findFirst();
            result.add(local.map(entry -> new Negotiated.CodecEntry(format.payloadType(), entry.codec(),
                    format.feedback(), format.rtxPayloadType())).orElse(format));
        }
        return result;
    }

    /// {@return whether a section's format list names `first` before `second`}
    private static boolean listsBefore(MediaDescription section, int first, int second) {
        var formats = section.formats();
        var firstIndex = formats.indexOf(Integer.toString(first));
        var secondIndex = formats.indexOf(Integer.toString(second));
        return firstIndex >= 0 && (secondIndex < 0 || firstIndex < secondIndex);
    }

    /// {@return the simulcast streams the exchange has Parley receive, one alternative each: those its own answer
    /// accepted when it answered, else those the answer sends that its offer asked to receive, with an `a=rid send`
    /// line, by [#acceptedStreams(List, Set)]}
    private static List<List<SdpAttribute.Simulcast.Stream>> receivedStreams(MediaDescription localSection,
                                                                           MediaDescription remoteSection,
                                                                           boolean localIsOfferer) {
        if (!localIsOfferer) {
            return simulcast(localSection).map(SdpAttribute.Simulcast::receive)
                    .orElse(List.of());
        }
        var sent = simulcast(remoteSection).map(SdpAttribute.Simulcast::send)
                .orElse(List.of());
        if (sent.isEmpty()) {
            return List.of();
        }
        var requested = new HashSet<String>();
        simulcast(localSection).map(SdpAttribute.Simulcast::receive).orElse(List.of())
                .forEach(alternatives -> alternatives.forEach(stream -> requested.add(stream.rid())));
        var declared = new HashSet<String>();
        for (var rid : remoteSection.attributes(SdpAttribute.Rid.class)) {
            if (rid.direction() == SdpAttribute.Rid.Direction.SEND && requested.contains(rid.id())) {
                declared.add(rid.id());
            }
        }
        return acceptedStreams(sent, declared);
    }

    /// {@return the codec negotiated under `payloadType`: the remote description's, unless it states no format
    /// parameters, as an answer that echoes the offer without its `a=fmtp` line does, when the offered one stands}
    private static Optional<Codec> negotiatedCodec(int payloadType, List<Negotiated.CodecEntry> remote,
                                                   List<Negotiated.CodecEntry> offered) {
        var stated = remote.stream().filter(entry -> entry.payloadType() == payloadType)
                .map(Negotiated.CodecEntry::codec).findFirst();
        if (stated.isPresent() && !stated.get().formatParameters().isEmpty()) {
            return stated;
        }
        return offered.stream().filter(entry -> entry.payloadType() == payloadType).map(Negotiated.CodecEntry::codec)
                .findFirst().or(() -> stated);
    }

    /// {@return the shortest time between two regular RTCP reports that a section's `a=rtcp-fb:... trr-int` asks
    /// for, the largest it names; zero when it names none, or one longer than [#MAX_TRR_INTERVAL], which RFC 8834
    /// section 7 has an endpoint ignore}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
    /// @spec https://www.rfc-editor.org/rfc/rfc8834.html RFC 8834: Media Transport and Use of RTP in WebRTC
    static Duration trrInterval(MediaDescription section) {
        var longest = 0L;
        for (var feedback : section.attributes(SdpAttribute.RtcpFb.class)) {
            if (feedback.type().equals("trr-int") && feedback.parameter().isPresent()) {
                var millis = unsigned(feedback.parameter().get(), 10);
                if (millis > 0 && millis <= MAX_TRR_INTERVAL.toMillis()) {
                    longest = Math.max(longest, millis);
                }
            }
        }
        return Duration.ofMillis(longest);
    }

    /// {@return the RTCP bandwidth in bits per second that `b=RS` and `b=RR` lines give, their sum; an empty optional
    /// unless both are present and the sum is at least [#MIN_RTCP_BANDWIDTH]}
    ///
    /// A smaller sum, zero included, which RFC 3556 makes turn RTCP off, would stretch the report interval past what
    /// congestion control and the peer's liveness checks tolerate, so it is ignored, as RFC 8834 section 7 has an
    /// endpoint do.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3556.html RFC 3556: Session Description Protocol (SDP) Bandwidth Modifiers for RTP Control Protocol (RTCP) Bandwidth
    /// @spec https://www.rfc-editor.org/rfc/rfc8834.html RFC 8834: Media Transport and Use of RTP in WebRTC
    static OptionalLong rtcpBandwidth(List<Bandwidth> bandwidths) {
        Long senders = null;
        Long receivers = null;
        for (var bandwidth : bandwidths) {
            if (bandwidth.type().equals(Bandwidth.RS) && senders == null) {
                senders = bandwidth.value();
            } else if (bandwidth.type().equals(Bandwidth.RR) && receivers == null) {
                receivers = bandwidth.value();
            }
        }
        if (senders == null || receivers == null || senders > Long.MAX_VALUE - receivers
                || senders + receivers < MIN_RTCP_BANDWIDTH) {
            return OptionalLong.empty();
        }
        return OptionalLong.of(senders + receivers);
    }

    /// {@return the payload bitrate cap that `b=` lines set, in bits per second: `TIAS` as is, else `AS` less the
    /// packet overhead of [#PACKET_OVERHEAD_BYTES] at the packet rate of the kind (50 per second for audio, one per
    /// [#VIDEO_PACKET_BYTES] of video), never below half the `AS` value; an empty optional when neither is set}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3890.html RFC 3890: A Transport Independent Bandwidth Modifier for the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc3556.html RFC 3556: Session Description Protocol (SDP) Bandwidth Modifiers for RTP Control Protocol (RTCP) Bandwidth
    static Optional<Long> payloadBitrate(List<Bandwidth> bandwidths, MediaKind kind) {
        for (var bandwidth : bandwidths) {
            if (bandwidth.type().equals(Bandwidth.TIAS) && bandwidth.bitsPerSecond().isPresent()) {
                return Optional.of(bandwidth.bitsPerSecond().getAsLong());
            }
        }
        for (var bandwidth : bandwidths) {
            if (bandwidth.type().equals(Bandwidth.AS) && bandwidth.bitsPerSecond().isPresent()) {
                var total = bandwidth.bitsPerSecond().getAsLong();
                var packetsPerSecond = kind == MediaKind.AUDIO ? AUDIO_PACKETS_PER_SECOND
                        : Math.ceilDiv(total, VIDEO_PACKET_BYTES * 8L);
                var overhead = packetsPerSecond * PACKET_OVERHEAD_BYTES * 8L;
                return Optional.of(Math.max(total - overhead, total / 2));
            }
        }
        return Optional.empty();
    }

    /// {@return the remote stream a section without simulcast announces through `a=ssrc`, `a=ssrc-group:FID` and
    /// `a=ssrc-group:FEC-FR`}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc5576.html RFC 5576: Source-Specific Media Attributes in the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc5956.html RFC 5956: Forward Error Correction Grouping Semantics in the Session Description Protocol
    private static Negotiated.ReceiveLayer remoteSsrcLayer(MediaDescription section) {
        var groups = section.attributes(SdpAttribute.SsrcGroup.class);
        var media = OptionalLong.empty();
        var rtx = OptionalLong.empty();
        for (var group : groups) {
            if (group.semantics().equals(SdpAttribute.SsrcGroup.FID) && group.ssrcs().size() >= 2) {
                media = OptionalLong.of(group.ssrcs().getFirst());
                rtx = OptionalLong.of(group.ssrcs().get(1));
                break;
            }
        }
        if (media.isEmpty()) {
            var ssrcs = section.attributes(SdpAttribute.Ssrc.class);
            if (!ssrcs.isEmpty()) {
                media = OptionalLong.of(ssrcs.getFirst().ssrc());
            }
        }
        var fec = OptionalLong.empty();
        if (media.isPresent()) {
            for (var group : groups) {
                if (group.semantics().equals(SdpAttribute.SsrcGroup.FEC_FR) && group.ssrcs().size() >= 2
                        && group.ssrcs().getFirst() == media.getAsLong()) {
                    fec = OptionalLong.of(group.ssrcs().get(1));
                    break;
                }
            }
        }
        return new Negotiated.ReceiveLayer(Optional.empty(), media, rtx, fec);
    }

    /// {@return the codecs of a section, from its formats, `a=rtpmap`, `a=fmtp` and `a=rtcp-fb` lines}
    ///
    /// A payload type the RTCP packet types overlap under RTP/RTCP multiplexing ([#collidesWithRtcp(int)]) is left
    /// out, so an answer never accepts it: every section a peer connection negotiates multiplexes RTCP.
    ///
    /// The `a=ptime` and `a=maxptime` of an audio section become the `ptime` and `maxptime` format parameters of
    /// each of its media codecs, the media type parameters those attributes carry in SDP, and take the place of a
    /// value an `a=fmtp` line gives them.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html#section-7 RFC 7587 section 7: Mapping to SDP Parameters
    static List<Negotiated.CodecEntry> remoteCodecs(MediaDescription section) {
        var feedback = section.attributes(SdpAttribute.RtcpFb.class);
        var result = new ArrayList<Negotiated.CodecEntry>();
        var kind = kindOf(section.media()).orElse(MediaKind.AUDIO);
        var ptime = kind == MediaKind.AUDIO ? section.attribute(SdpAttribute.Ptime.class)
                : Optional.<SdpAttribute.Ptime>empty();
        var maxPtime = kind == MediaKind.AUDIO ? section.attribute(SdpAttribute.MaxPtime.class)
                : Optional.<SdpAttribute.MaxPtime>empty();
        for (var rtp : RtpCodec.of(section)) {
            if (collidesWithRtcp(rtp.payloadType())) {
                continue;
            }
            var parameters = rtp.fmtpValue().map(text -> new SdpAttribute.Fmtp(rtp.payloadType(), text).parameterMap())
                    .orElse(Map.of());
            var mime = (kind == MediaKind.AUDIO ? "audio/" : "video/") + rtp.name();
            Codec codec;
            try {
                codec = new Codec(mime, rtp.clockRate(),
                        kind == MediaKind.AUDIO ? OptionalInt.of(rtp.channelCount()) : OptionalInt.empty(),
                        lowerCaseKeys(parameters));
            } catch (IllegalArgumentException exception) {
                continue;
            }
            if ((ptime.isPresent() || maxPtime.isPresent()) && !CodecCatalog.isAuxiliary(codec)
                    && !CodecCatalog.subtype(codec).equals(CodecCatalog.TELEPHONE_EVENT)) {
                var merged = new LinkedHashMap<>(codec.formatParameters());
                ptime.ifPresent(value -> merged.put(CodecCatalog.PTIME,
                        Integer.toString(value.milliseconds())));
                maxPtime.ifPresent(value -> merged.put(CodecCatalog.MAX_PTIME,
                        Integer.toString(value.milliseconds())));
                codec = withParameters(codec, merged);
            }
            // A hash set keeps the first of each mechanism in linear time: a section may list any number of a=rtcp-fb
            // lines, and a wildcard one applies to every codec
            var fbs = new LinkedHashSet<RtcpFeedback>();
            for (var fb : feedback) {
                if (isCongestionControlFeedback(fb)) {
                    continue;
                }
                if (fb.payloadType().isEmpty() || fb.payloadType().getAsInt() == rtp.payloadType()) {
                    fbs.add(new RtcpFeedback(fb.type(), fb.parameter()));
                }
            }
            result.add(new Negotiated.CodecEntry(rtp.payloadType(), codec, List.copyOf(fbs), OptionalInt.empty()));
        }
        return result;
    }

    /// {@return whether an RTP payload type is one of `64..95`, which RFC 5761 forbids when RTP and RTCP share a
    /// port: with the marker bit set, the second byte of such a packet is `192..223`, the range of the RTCP packet
    /// types, so the receiver takes the packet for RTCP}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
    static boolean collidesWithRtcp(int payloadType) {
        return payloadType >= 64 && payloadType <= 95;
    }

    /// {@return a parameter map with lower-case keys, in order}
    private static Map<String, String> lowerCaseKeys(Map<String, String> parameters) {
        var result = new LinkedHashMap<String, String>();
        parameters.forEach((key, value) -> result.putIfAbsent(key.toLowerCase(Locale.ROOT), value));
        return result;
    }


    /// Records a local candidate a transport gathered.
    ///
    /// @return the media section the candidate belongs to: its tag and index, or an empty optional when the transport
    ///         is no longer in use
    Optional<IceCandidateInit> localCandidate(String transportId, String candidate) {
        var credentials = gathering.get(transportId);
        if (credentials == null || !ofGeneration(candidate, credentials.usernameFragment())) {
            return Optional.empty();
        }
        var list = localCandidates.computeIfAbsent(transportId, ignored -> new ArrayList<>());
        if (!list.contains(candidate)) {
            list.add(candidate);
        }
        return carrierOf(transportId).map(carrier -> new IceCandidateInit("candidate:" + candidate,
                Optional.of(carrier.getKey()), OptionalInt.of(carrier.getValue()),
                Optional.ofNullable(gathering.get(transportId)).map(Negotiated.IceCredentials::usernameFragment)));
    }

    /// {@return whether a candidate belongs to the generation of `ufrag`: it names no `ufrag` or names that one}
    ///
    /// A candidate an agent reported for a restart a rollback has since discarded names the abandoned generation.
    private static boolean ofGeneration(String candidate, String ufrag) {
        var tokens = candidate.split(" ");
        for (var index = 8; index + 1 < tokens.length; index += 2) {
            if (tokens[index].equals("ufrag")) {
                return tokens[index + 1].equals(ufrag);
            }
        }
        return true;
    }

    /// Records that a transport finished gathering.
    ///
    /// @return the end of candidates of the media section the transport belongs to, with the generation's username
    ///         fragment, the W3C `icecandidate` event with an empty candidate that each `RTCIceTransport` raises when it
    ///         finishes gathering; an empty optional when the transport already finished this generation or is no
    ///         longer in use
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    Optional<IceCandidateInit> localGatheringComplete(String transportId) {
        if (!localComplete.add(transportId)) {
            return Optional.empty();
        }
        var credentials = gathering.get(transportId);
        if (credentials == null) {
            return Optional.empty();
        }
        return carrierOf(transportId).map(carrier -> new IceCandidateInit("", Optional.of(carrier.getKey()),
                OptionalInt.of(carrier.getValue()), Optional.of(credentials.usernameFragment())));
    }

    /// {@return the tag and the index of the section of the latest local description that carries the candidates of
    /// `transportId`: the section the description lists them on (the tagged section of a BUNDLE group, or the
    /// section that runs its own transport), else the first section given to the transport that has a port, or an
    /// empty optional when there is none}
    ///
    /// A trickled candidate names the section [#withGathered] writes it on, so a peer that reads the candidates of a
    /// BUNDLE group from its tagged section alone gets the trickled ones too.
    private Optional<Map.Entry<String, Integer>> carrierOf(String transportId) {
        var description = pendingLocal != null ? pendingLocal : currentLocal;
        if (description == null) {
            return Optional.empty();
        }
        var sections = description.sdp().media();
        for (var index = 0; index < sections.size(); index++) {
            var section = sections.get(index);
            var mid = section.mid().orElse(null);
            if (mid != null && section.port() != 0 && transportId.equals(localTransportOf.get(mid))
                    && section.hasAttribute("ice-ufrag")
                    && isTransportOwner(description.sdp(), section, localTransportOf)) {
                return Optional.of(Map.entry(mid, index));
            }
        }
        for (var index = 0; index < sections.size(); index++) {
            var section = sections.get(index);
            var mid = section.mid().orElse(null);
            if (mid != null && section.port() != 0 && transportId.equals(localTransportOf.get(mid))
                    && section.hasAttribute("ice-ufrag")) {
                return Optional.of(Map.entry(mid, index));
            }
        }
        for (var index = 0; index < sections.size(); index++) {
            var section = sections.get(index);
            var mid = section.mid().orElse(null);
            if (mid != null && section.port() != 0 && transportId.equals(localTransportOf.get(mid))) {
                return Optional.of(Map.entry(mid, index));
            }
        }
        return Optional.empty();
    }

    /// {@return whether a media section of the pending or the current remote description carries `ufrag`, through
    /// the section whose transport it runs on}
    ///
    /// @throws InvalidStateException if no remote description is applied
    boolean isRemoteUsernameFragment(String ufrag) {
        if (pendingRemote == null && currentRemote == null) {
            throw new InvalidStateException("addIceCandidate needs a remote description");
        }
        for (var description : new Description[]{pendingRemote, currentRemote}) {
            if (description == null) {
                continue;
            }
            var sdp = description.sdp();
            for (var section : sdp.media()) {
                if (sdp.attribute(transportSection(sdp, section), SdpAttribute.IceUfrag.class)
                        .map(SdpAttribute.IceUfrag::ufrag).filter(ufrag::equals).isPresent()) {
                    return true;
                }
            }
        }
        return false;
    }

    /// Adds a trickled remote candidate, the JSEP `addIceCandidate`.
    ///
    /// A candidate whose username fragment is the current remote description's, while a pending one restarts ICE,
    /// is a late candidate of the old generation: it is accepted and ignored. So is a candidate the section and
    /// generation already hold, one past the [#MAX_TRICKLED_CANDIDATES] they keep, and one of a bundled section of
    /// the remote offer other than its tagged one, which names a transport of the offerer that BUNDLE discards.
    ///
    /// @return the transport the candidate belongs to and the candidate text, or an empty optional when the
    ///         transport does not run yet and the candidate waits for the answer, provisional or final, or the
    ///         candidate is ignored
    /// @throws InvalidStateException   if no remote description is applied
    /// @throws OperationErrorException if the candidate matches no section, carries a username fragment no applied
    ///                                 remote description has for its section, or is malformed by
    ///                                 [#isWellFormedCandidate(String)]
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    Optional<Map.Entry<String, String>> addIceCandidate(IceCandidateInit init) {
        var description = pendingRemote != null ? pendingRemote : currentRemote;
        if (description == null) {
            throw new InvalidStateException("addIceCandidate needs a remote description");
        }
        var sections = description.sdp().media();
        MediaDescription section = null;
        if (init.sdpMid().isPresent()) {
            section = description.sdp().mediaByMid(init.sdpMid().get()).orElse(null);
        } else if (init.sdpMLineIndex().isPresent() && init.sdpMLineIndex().getAsInt() < sections.size()) {
            section = sections.get(init.sdpMLineIndex().getAsInt());
        }
        if (section == null || section.mid().isEmpty()) {
            throw new OperationErrorException("the candidate matches no media section");
        }
        var mid = section.mid().get();
        var ufrag = description.sdp().attribute(transportSection(description.sdp(), section),
                SdpAttribute.IceUfrag.class).map(SdpAttribute.IceUfrag::ufrag);
        if (init.usernameFragment().isPresent() && !init.usernameFragment().equals(ufrag)) {
            if (description != currentRemote && currentRemote != null
                    && init.usernameFragment().equals(currentRemote.sdp().mediaByMid(mid)
                    .flatMap(current -> currentRemote.sdp().attribute(transportSection(currentRemote.sdp(), current),
                            SdpAttribute.IceUfrag.class))
                    .map(SdpAttribute.IceUfrag::ufrag))) {
                // A late candidate of the generation the pending remote description restarts: accepted, not used.
                return Optional.empty();
            }
            throw new OperationErrorException("the candidate belongs to another ICE generation");
        }
        if (section.isRejected()) {
            return Optional.empty();
        }
        // the transports of a provisional answer already run, so its candidates reach them before the final answer
        var running = provisional != null ? provisional : negotiated;
        var negotiatedTransport = running == null ? null : running.transports().stream()
                .filter(candidate -> candidate.mids().contains(mid)).findFirst().orElse(null);
        // a candidate an offerer trickled for a bundled section other than the tagged one belongs to the transport
        // the offerer runs that section on until BUNDLE is accepted, not to the group's: kept, not used
        var transport = negotiatedTransport == null || !negotiatedTransport.candidateMids().contains(mid) ? null
                : negotiatedTransport.id();
        var generation = trickledGeneration(mid, ufrag.orElse(""));
        if (init.isEndOfCandidates()) {
            generation.complete = true;
            return transport == null ? Optional.empty() : Optional.of(Map.entry(transport, ""));
        }
        var value = init.candidateValue();
        if (!isWellFormedCandidate(value)) {
            throw new OperationErrorException("malformed candidate");
        }
        if (generation.candidates.contains(value)) {
            return Optional.empty();
        }
        if (generation.candidates.size() >= MAX_TRICKLED_CANDIDATES) {
            return Optional.empty();
        }
        generation.candidates.add(value);
        return transport == null ? Optional.empty() : Optional.of(Map.entry(transport, value));
    }

    /// {@return whether `value` follows the `candidate-attribute` grammar: a foundation of 1 to 32 `ice-char`, a
    /// component id of 1 to 256, a transport token, a 32-bit priority, a connection address token, a port, `typ` and a
    /// candidate type token, then complete name and value pairs, `rport` a port}
    ///
    /// A transport or candidate type Parley does not know is well formed: the ICE agent ignores the candidate, as
    /// RFC 8839 section 5.1 asks, and only a candidate the grammar refuses fails `addIceCandidate`.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html#section-5.1 RFC 8839 section 5.1: "candidate" Attribute
    static boolean isWellFormedCandidate(String value) {
        if (value.isEmpty() || value.length() > MAX_CANDIDATE_LENGTH || value.indexOf('\n') >= 0
                || value.indexOf('\r') >= 0) {
            return false;
        }
        // Read in place, token by token, as every trickled candidate passes here: no split, no substring
        var position = 0;
        var end = value.length();
        while (position < end && Character.isWhitespace(value.charAt(position))) {
            position++;
        }
        while (end > position && Character.isWhitespace(value.charAt(end - 1))) {
            end--;
        }
        var count = 0;
        var relatedPort = false;
        while (position < end) {
            var start = position;
            while (position < end && !isCandidateSeparator(value.charAt(position))) {
                position++;
            }
            if (!isWellFormedCandidateToken(value, start, position, count, relatedPort)) {
                return false;
            }
            relatedPort = count >= 8 && count % 2 == 0 && position - start == 5
                    && value.regionMatches(true, start, "rport", 0, 5);
            count++;
            while (position < end && isCandidateSeparator(value.charAt(position))) {
                position++;
            }
        }
        return count >= 8 && count % 2 == 0;
    }

    /// {@return whether `c` separates the tokens of a candidate: a space or a tab}
    private static boolean isCandidateSeparator(char c) {
        return c == ' ' || c == '\t';
    }

    /// {@return whether the token of `value` from `start` to `end` is well formed as the token at `index` of a
    /// candidate}
    ///
    /// @param relatedPort whether the token before it, at an extension name position, is `rport`
    private static boolean isWellFormedCandidateToken(String value, int start, int end, int index,
                                                      boolean relatedPort) {
        return switch (index) {
            case 0 -> end - start <= 32 && isIceChars(value, start, end);
            case 1 -> {
                var component = unsigned(value, start, end, 3);
                yield component >= 1 && component <= 256;
            }
            case 3 -> {
                var priority = unsigned(value, start, end, 10);
                yield priority >= 0 && priority <= 0xFFFF_FFFFL;
            }
            case 5 -> isPort(value, start, end);
            case 6 -> end - start == 3 && value.regionMatches(true, start, "typ", 0, 3);
            case 2, 4, 7 -> isToken(value, start, end);
            default -> index % 2 == 0 ? isToken(value, start, end) : !relatedPort || isPort(value, start, end);
        };
    }

    /// {@return whether every character of `value` from `start` to `end` is an `ice-char`: a letter, a digit, `+` or
    /// `/`}
    private static boolean isIceChars(String value, int start, int end) {
        for (var i = start; i < end; i++) {
            var c = value.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/')) {
                return false;
            }
        }
        return true;
    }

    /// {@return whether the text of `value` from `start` to `end` is a non-empty run of visible ASCII characters}
    private static boolean isToken(String value, int start, int end) {
        if (start == end) {
            return false;
        }
        for (var i = start; i < end; i++) {
            var c = value.charAt(i);
            if (c <= 0x20 || c >= 0x7F) {
                return false;
            }
        }
        return true;
    }

    /// {@return whether the text of `value` from `start` to `end` is a port: 1 to 5 digits, at most 65535}
    private static boolean isPort(String value, int start, int end) {
        var port = unsigned(value, start, end, 5);
        return port >= 0 && port <= 0xFFFF;
    }

    /// {@return the decimal number `text` holds when it has 1 to `maxDigits` digits, else `-1`}
    private static long unsigned(String text, int maxDigits) {
        return unsigned(text, 0, text.length(), maxDigits);
    }

    /// {@return the decimal number the text of `value` from `start` to `end` holds when it has 1 to `maxDigits`
    /// digits, else `-1`}
    private static long unsigned(String value, int start, int end, int maxDigits) {
        if (start == end || end - start > maxDigits) {
            return -1;
        }
        var result = 0L;
        for (var i = start; i < end; i++) {
            var c = value.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
            result = result * 10 + (c - '0');
        }
        return result;
    }


    /// {@return the sections of a description by identification tag, the first of a repeated tag winning as
    /// [SessionDescription#mediaByMid(String)] does}
    private static Map<String, MediaDescription> byMid(SessionDescription description) {
        var result = new HashMap<String, MediaDescription>();
        for (var section : description.media()) {
            section.mid().ifPresent(mid -> result.putIfAbsent(mid, section));
        }
        return result;
    }

    /// {@return the trickled candidates of a section for the ICE generation that `description` names for it, or
    /// `null` when none were trickled}
    private RemoteGeneration remoteGeneration(String mid, SessionDescription description, MediaDescription section) {
        var generations = remoteCandidates.get(mid);
        return generations == null ? null : generations.get(remoteUfrag(description, section));
    }

    /// {@return the trickled candidates of a section for the ICE generation of `ufrag`, created when absent}
    ///
    /// The generations of the section that neither the current nor the pending remote description names are
    /// dropped: they belong to a description an ICE restart replaced or a rollback discarded.
    private RemoteGeneration trickledGeneration(String mid, String ufrag) {
        var generations = remoteCandidates.computeIfAbsent(mid, ignored -> new HashMap<>());
        var current = remoteUfrag(currentRemote, mid);
        var pending = remoteUfrag(pendingRemote, mid);
        generations.keySet().removeIf(key -> !key.equals(ufrag) && !key.equals(current) && !key.equals(pending));
        return generations.computeIfAbsent(ufrag, ignored -> new RemoteGeneration());
    }

    /// {@return the remote username fragment `description` gives the section `mid`, or `null` when there is no
    /// such description or section}
    private static String remoteUfrag(Description description, String mid) {
        if (description == null) {
            return null;
        }
        return description.sdp().mediaByMid(mid).map(section -> remoteUfrag(description.sdp(), section)).orElse(null);
    }

    /// {@return the username fragment of a section, from the section or the session level, or an empty string}
    private static String remoteUfrag(SessionDescription description, MediaDescription section) {
        return description.attribute(transportSection(description, section), SdpAttribute.IceUfrag.class)
                .map(SdpAttribute.IceUfrag::ufrag).orElse("");
    }

    /// {@return whether `description` has an application section it does not reject}
    ///
    /// Data is negotiated only while both current descriptions have one: a local offer's own section is never
    /// rejected, so a section the answer rejected shows only in the remote description, or in a local answer.
    private static boolean hasDataSection(Description description) {
        return description != null && description.sdp().media().stream()
                .anyMatch(section -> section.media().equals("application") && !section.isRejected());
    }

    /// {@return whether the connection needs a new offer/answer exchange, the W3C "check if negotiation is needed"}
    boolean isNegotiationNeeded() {
        if (state != SignalingState.STABLE) {
            return false;
        }
        if (iceRestartRequested) {
            return true;
        }
        var description = currentLocal;
        if (dataRequested && !(hasDataSection(description) && hasDataSection(currentRemote))) {
            return true;
        }
        var localSections = description == null ? Map.<String, MediaDescription>of() : byMid(description.sdp());
        var remoteSections = currentRemote == null ? Map.<String, MediaDescription>of() : byMid(currentRemote.sdp());
        for (var transceiver : connection.transceiverList()) {
            if (transceiver.stopped) {
                // a transceiver a rejecting remote offer stopped keeps its section live in the current descriptions
                // when that offer is rolled back, until a negotiation rejects it there too
                if (transceiver.mid != null && (isLive(localSections.get(transceiver.mid))
                        || isLive(remoteSections.get(transceiver.mid)))) {
                    return true;
                }
                continue;
            }
            if (transceiver.stopping) {
                if (transceiver.mid != null && description != null
                        && Optional.ofNullable(localSections.get(transceiver.mid))
                        .filter(section -> !section.isRejected()).isPresent()) {
                    return true;
                }
                continue;
            }
            if (transceiver.mid == null || description == null) {
                return true;
            }
            var section = localSections.get(transceiver.mid);
            if (section == null) {
                return true;
            }
            if (transceiver.direction.sends()) {
                var msids = section.attributes(SdpAttribute.Msid.class);
                // A section that did not send has no a=msid line at all, which differs from any set of associated
                // stream ids, the empty one included: a sender with no streams announces itself as "-"
                if (msids.isEmpty()) {
                    return true;
                }
                var announced = msids.stream().map(SdpAttribute.Msid::streamId)
                        .filter(stream -> !stream.equals("-")).collect(java.util.stream.Collectors.toSet());
                if (!announced.equals(Set.copyOf(transceiver.sender().streams()))) {
                    return true;
                }
                var announcedSsrcs = section.attributes(SdpAttribute.Ssrc.class).stream()
                        .map(SdpAttribute.Ssrc::ssrc).collect(java.util.stream.Collectors.toSet());
                if (!announcedSsrcs.isEmpty() && transceiver.sender().layers().stream()
                        .anyMatch(layer -> !announcedSsrcs.contains(layer.ssrc()))) {
                    return true;
                }
            }
            var localDirection = description.sdp().direction(section);
            var wanted = toSdp(transceiver.direction);
            if (description.type() == JsepType.OFFER) {
                var remoteSection = Optional.ofNullable(remoteSections.get(transceiver.mid));
                var remoteDirection = remoteSection.map(remoteValue -> currentRemote.sdp().direction(remoteValue))
                        .orElse(MediaDirection.INACTIVE);
                if (localDirection != wanted && remoteDirection.reverse() != wanted) {
                    return true;
                }
            } else {
                var offered = Optional.ofNullable(remoteSections.get(transceiver.mid))
                        .map(remoteValue -> currentRemote.sdp().direction(remoteValue).reverse())
                        .orElse(MediaDirection.INACTIVE);
                if (localDirection != wanted.intersect(offered)) {
                    return true;
                }
            }
        }
        return false;
    }


    /// {@return whether `section` is present and not rejected}
    private static boolean isLive(MediaDescription section) {
        return section != null && !section.isRejected();
    }

    /// {@return the transceiver bound to `mid`, or `null`}
    private RtpTransceiver transceiverByMid(String mid) {
        for (var transceiver : connection.transceiverList()) {
            if (mid.equals(transceiver.mid)) {
                return transceiver;
            }
        }
        return null;
    }

    /// {@return every identification tag in use in a description or by a transceiver}
    private Set<String> usedMids() {
        var result = usedMidsExcludingData();
        if (dataMid != null) {
            result.add(dataMid);
        }
        return result;
    }

    /// {@return every identification tag in use, the data section's excepted}
    private Set<String> usedMidsExcludingData() {
        var result = new HashSet<>(sessionMids);
        if (dataMid != null) {
            result.remove(dataMid);
        }
        for (var description : new Description[]{currentLocal, pendingLocal, currentRemote, pendingRemote}) {
            if (description != null) {
                for (var section : description.sdp().media()) {
                    section.mid().filter(mid -> !mid.equals(dataMid)).ifPresent(result::add);
                }
            }
        }
        for (var transceiver : connection.transceiverList()) {
            if (transceiver.mid != null) {
                result.add(transceiver.mid);
            }
        }
        return result;
    }

    /// {@return `description`, after recording the identification tags of its sections as used by the session}
    private Description remembered(Description description) {
        description.sdp().media().forEach(section -> section.mid().ifPresent(sessionMids::add));
        for (var section : description.sdp().media()) {
            if (section.media().equals("application") || section.mid().isEmpty()) {
                continue;
            }
            var history = streamHistory.computeIfAbsent(section.mid().get(), _ -> new HashMap<>());
            describeSection(section, history);
        }
        return description;
    }

    /// {@return the smallest decimal identification tag not in `used`, which is then added to it}
    private static String nextMid(Set<String> used) {
        for (var candidate = 0; ; candidate++) {
            var mid = Integer.toString(candidate);
            if (used.add(mid)) {
                return mid;
            }
        }
    }

    /// {@return the payload type of a codec configuration, allocating one when it has none}
    private int payloadType(Codec codec) {
        return payloadType(CodecCatalog.key(codec), codec);
    }

    /// {@return the payload type of the configuration named `key`, allocating one when it has none}
    private int payloadType(String key, Codec codec) {
        return payloadType(key, codec, Set.of());
    }

    /// {@return the payload type of the configuration named `key`, allocating one outside `excluded` when it has
    /// none}
    private int payloadType(String key, Codec codec, Set<Integer> excluded) {
        var existing = payloadTypes.get(key);
        if (existing != null) {
            return existing;
        }
        var preferred = key.startsWith("rtx:") ? OptionalInt.empty() : CodecCatalog.preferredPayloadType(codec);
        // a number either description of the session already uses keeps its meaning, so it is taken last: first
        // among those only a remote description lists, for a format it offered that no answer accepted
        var used = new HashSet<>(payloadTypes.values());
        used.addAll(excluded);
        used.addAll(describedPayloadTypes(true));
        var chosen = freePayloadType(preferred, used);
        if (chosen < 0) {
            used = new HashSet<>(payloadTypes.values());
            used.addAll(excluded);
            used.addAll(describedPayloadTypes(false));
            chosen = freePayloadType(preferred, used);
        }
        if (chosen < 0) {
            throw new OperationErrorException("no dynamic payload type left");
        }
        payloadTypes.put(key, chosen);
        return chosen;
    }

    /// {@return the preferred payload type when free, else the first free dynamic one, or `-1` when none is}
    private static int freePayloadType(OptionalInt preferred, Set<Integer> used) {
        if (preferred.isPresent() && !used.contains(preferred.getAsInt())) {
            return preferred.getAsInt();
        }
        for (var candidate = 96; candidate <= 127; candidate++) {
            if (!used.contains(candidate) && !reserved(candidate)) {
                return candidate;
            }
        }
        for (var candidate = 35; candidate <= 63; candidate++) {
            if (!used.contains(candidate)) {
                return candidate;
            }
        }
        return -1;
    }

    /// {@return the payload types the RTP sections of the current and pending local descriptions list, and of the
    /// remote ones when `remote` is set}
    private Set<Integer> describedPayloadTypes(boolean remote) {
        var result = new HashSet<Integer>();
        for (var description : remote ? Arrays.asList(currentLocal, pendingLocal, currentRemote, pendingRemote)
                : Arrays.asList(currentLocal, pendingLocal)) {
            if (description == null) {
                continue;
            }
            for (var section : description.sdp().media()) {
                if (section.media().equals("application")) {
                    continue;
                }
                for (var format : section.formats()) {
                    try {
                        result.add(Integer.parseInt(format));
                    } catch (NumberFormatException ignored) {
                        // a format that is not a payload type names nothing to keep
                    }
                }
            }
        }
        return result;
    }

    /// {@return whether a payload type is kept for a codec browsers give it}
    private static boolean reserved(int payloadType) {
        return payloadType == 111 || payloadType == 126 || payloadType == 110;
    }

    /// Records the payload type an offer gave a codec, so later offers keep it.
    private void adoptPayloadType(Codec codec, int payloadType) {
        adoptPayloadType(CodecCatalog.key(codec), payloadType);
    }

    /// Records the payload type an answered offer gave the configuration named `key`, replacing the number the
    /// configuration had and taking the number from any other configuration that held it: the numbers the answer
    /// negotiates are the ones a later offer must keep (RFC 3264 section 8.3.2).
    private void adoptPayloadType(String key, int payloadType) {
        payloadTypes.values().removeIf(value -> value == payloadType);
        payloadTypes.put(key, payloadType);
    }

    /// {@return the payload type a subsequent offer gives the configuration named `key` in a section whose answered
    /// numbers are `negotiated`: the answered number, else the session-wide one when neither the answered section
    /// nor any description of the media stream gives it another configuration, else a fresh one}
    ///
    /// A number an offer or answer gave a format of the media stream keeps naming that format (RFC 3264 section
    /// 8.3.2), so the session-wide number, which a rolled-back or superseded local offer may have allocated, is
    /// checked against `described`, the configuration each description of the stream gave each number, and a fresh
    /// number is never one of those `described` gives another configuration.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
    private int offerPayloadType(String key, Codec codec, Map<String, Integer> negotiated,
                                 Map<Integer, String> described) {
        var kept = negotiated.get(key);
        if (kept != null) {
            return kept;
        }
        var payloadType = payloadType(key, codec);
        var holder = described.get(payloadType);
        if (!negotiated.containsValue(payloadType) && (holder == null || holder.equals(key))) {
            return payloadType;
        }
        payloadTypes.remove(key);
        var excluded = new HashSet<>(negotiated.values());
        described.forEach((number, configuration) -> {
            if (!configuration.equals(key)) {
                excluded.add(number);
            }
        });
        return payloadType(key, codec, excluded);
    }

    /// {@return the configuration the RTP sections tagged `mid` of the current and pending descriptions, local and
    /// remote, give each payload type, then each earlier description of the session gave it, under the keys of
    /// [#payloadType(String, Codec)], or an empty key for a format that names no configuration this side can match}
    private Map<Integer, String> streamPayloadTypes(String mid) {
        var result = new HashMap<>(describedPayloadTypes().getOrDefault(mid, Map.of()));
        streamHistory.getOrDefault(mid, Map.of()).forEach(result::putIfAbsent);
        return result;
    }

    /// {@return the configuration the RTP sections of the current and pending descriptions, local and remote, give
    /// each payload type, by identification tag, as [#describeSection(MediaDescription, Map)] adds them}
    ///
    /// The index is rebuilt only when one of the four descriptions changes, so an offer of many sections reads each
    /// description once instead of once per section.
    private Map<String, Map<Integer, String>> describedPayloadTypes() {
        var descriptions = new Description[]{currentLocal, pendingLocal, currentRemote, pendingRemote};
        if (indexedDescriptions != null && Arrays.equals(indexedDescriptions, descriptions,
                (left, right) -> left == right ? 0 : 1)) {
            return describedPayloadTypes;
        }
        var index = new HashMap<String, Map<Integer, String>>();
        for (var description : descriptions) {
            if (description == null) {
                continue;
            }
            for (var section : description.sdp().media()) {
                if (section.media().equals("application")) {
                    continue;
                }
                var mid = section.mid();
                if (mid.isPresent()) {
                    describeSection(section, index.computeIfAbsent(mid.get(), _ -> new HashMap<>()));
                }
            }
        }
        indexedDescriptions = descriptions;
        describedPayloadTypes = index;
        return index;
    }

    /// Adds to `result` the configuration an RTP section gives each payload type it lists, under the keys of
    /// [#payloadType(String, Codec)], or an empty key for a format that names no configuration this side can match,
    /// keeping the configuration `result` already gives a number.
    private static void describeSection(MediaDescription section, Map<Integer, String> result) {
        sectionPayloadTypes(section).forEach((key, payloadType) -> result.putIfAbsent(payloadType, key));
        for (var format : section.formats()) {
            try {
                result.putIfAbsent(Integer.parseInt(format), "");
            } catch (NumberFormatException ignored) {
                // a format that is not a payload type names nothing to keep
            }
        }
    }

    /// {@return the payload type a negotiated section gives each configuration, under the keys of
    /// [#payloadType(String, Codec)]: an RTX format under `rtx:` and the key of the format its `apt` names}
    private static Map<String, Integer> sectionPayloadTypes(MediaDescription section) {
        var entries = remoteCodecs(section);
        var byFormat = new HashMap<String, Codec>();
        entries.forEach(entry -> byFormat.putIfAbsent(Integer.toString(entry.payloadType()), entry.codec()));
        var result = new HashMap<String, Integer>();
        for (var entry : entries) {
            if (!CodecCatalog.subtype(entry.codec()).equals(CodecCatalog.RTX)) {
                result.putIfAbsent(CodecCatalog.key(entry.codec()), entry.payloadType());
                continue;
            }
            CodecCatalog.parameter(entry.codec(), "apt").map(byFormat::get).ifPresent(primary ->
                    result.putIfAbsent("rtx:" + CodecCatalog.key(primary), entry.payloadType()));
        }
        return result;
    }

    /// Records the id a description gave a header extension, so later offers keep it, unless the extension already has
    /// one or another extension holds the id: one id never names two extensions.
    private void adoptExtensionId(URI uri, int id) {
        if (isValidExtensionId(id) && !extensionIds.containsKey(uri) && !extensionIds.containsValue(id)) {
            extensionIds.put(uri, id);
        }
    }

    /// Records the ids a description of a completed negotiation binds in [#boundExtensionIds], and drops an id of
    /// [#extensionIds] a local offer proposed that the description binds to another extension, so later offers never
    /// move that extension onto it.
    private void bindExtensionIds(SessionDescription description) {
        for (var section : description.media()) {
            for (var extmap : extmaps(description, section)) {
                var id = extmap.id();
                if (!isValidExtensionId(id)) {
                    continue;
                }
                var uri = boundExtensionIds.computeIfAbsent(id, ignored -> extmap.uri());
                extensionIds.entrySet().removeIf(entry -> entry.getValue() == id && !entry.getKey().equals(uri));
                adoptExtensionId(uri, id);
            }
        }
    }

    /// {@return whether the session bound the header extension id `id` to another extension than `uri`}
    private boolean boundToOther(int id, URI uri) {
        var bound = boundExtensionIds.get(id);
        return bound != null && !bound.equals(uri);
    }

    /// {@return whether a header extension id is in the valid range `1..255`, the ids an RTP header can carry, rather
    /// than the extended range `4096..4351` only an offer may use}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    static boolean isValidExtensionId(int id) {
        return id >= 1 && id <= 255;
    }

    /// {@return the `a=extmap` lines that apply to `section` of `description`: its own, or those of the session level
    /// when it lists none, since an extension map at the session level applies to every media section}
    ///
    /// [RemoteDescriptionValidator] refuses a remote description that lists extensions at both levels, so a section
    /// never takes some of its extensions from each.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    static List<SdpAttribute.Extmap> extmaps(SessionDescription description, MediaDescription section) {
        var own = section.attributes(SdpAttribute.Extmap.class);
        return own.isEmpty() ? description.attributes(SdpAttribute.Extmap.class) : own;
    }

    /// The valid-range ids one answer gives the extensions its offer lists at extended-range ids.
    ///
    /// RFC 8285 section 7 lets an offer use the ids `4096..4351` and has the answerer move each extension it accepts
    /// to a valid-range id the offer does not use: an extension left on an extended-range id cannot be used. An
    /// extension takes the valid id the offer gives it in another section, then the id the session already gave it,
    /// then the lowest free one; the one-byte range `1..14` comes first, and the two-byte range `16..255` is used
    /// only when the offer allows mixing the two forms. One extension takes one id across the answer, so a BUNDLE
    /// group names it once.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    private final class AnswerExtensionIds {
        /// The extension each valid-range id of the offer, or of this answer's remapping, names.
        private final Map<Integer, URI> owners = new HashMap<>();
        /// Whether the offer carries `a=extmap-allow-mixed`, which the answer echoes.
        private final boolean allowMixed;

        AnswerExtensionIds(SessionDescription offer) {
            this.allowMixed = offer.attribute(SdpAttribute.ExtmapAllowMixed.class).isPresent();
            offer.attributes(SdpAttribute.Extmap.class).forEach(this::claim);
            offer.media().forEach(section -> section.attributes(SdpAttribute.Extmap.class).forEach(this::claim));
        }

        /// Records the id an offered extension holds, when it is a valid-range one.
        private void claim(SdpAttribute.Extmap extmap) {
            if (isValidExtensionId(extmap.id())) {
                owners.putIfAbsent(extmap.id(), extmap.uri());
            }
        }

        /// {@return the valid-range id the answer gives an extension offered at an extended-range id, or an empty
        /// optional when every id the answer may use is taken}
        OptionalInt remap(URI uri) {
            for (var entry : owners.entrySet()) {
                if (entry.getValue().equals(uri)) {
                    return OptionalInt.of(entry.getKey());
                }
            }
            var preferred = extensionIds.get(uri);
            if (preferred != null && usable(preferred) && !owners.containsKey(preferred)
                    && !boundToOther(preferred, uri)) {
                owners.put(preferred, uri);
                return OptionalInt.of(preferred);
            }
            for (var candidate = 1; candidate <= 255; candidate++) {
                if (usable(candidate) && !owners.containsKey(candidate) && !boundToOther(candidate, uri)) {
                    owners.put(candidate, uri);
                    return OptionalInt.of(candidate);
                }
            }
            return OptionalInt.empty();
        }

        /// {@return whether the answer may give an extension `id`: a one-byte id always, a two-byte one only when
        /// the offer allows mixing the forms; `15` is reserved in the one-byte form}
        private boolean usable(int id) {
            return id >= 1 && id <= 14 || allowMixed && id >= 16 && id <= 255;
        }
    }

    /// The header extension ids of one offer being written, which never change [#extensionIds]: an offer that is
    /// never applied, or is rolled back, allocates nothing.
    ///
    /// A section already negotiated keeps the ids its current description gave its extensions, as RFC 9429 section
    /// 5.2.2 has a subsequent offer do; any other extension takes the id it has elsewhere in the offer or in the
    /// current descriptions, then the session's own, then the lowest free one. One id names one extension across
    /// the offer, as RFC 8285 section 5 asks of a section and RFC 9143 section 9.2 of a BUNDLE group, and an id the
    /// session bound to an extension ([#boundExtensionIds]) is never offered for another one.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html#section-5.2.2 RFC 9429 section 5.2.2: Subsequent Offers
    private final class OfferExtensionIds {
        /// The extension each id of the offer names, seeded with those of the current descriptions and the ids the
        /// session bound.
        private final Map<Integer, URI> owners = new HashMap<>();
        /// The id of each extension, by identification tag, in the current local description.
        private final Map<String, Map<URI, Integer>> negotiated = new HashMap<>();

        OfferExtensionIds() {
            if (currentLocal != null) {
                for (var section : currentLocal.sdp().media()) {
                    var ids = new HashMap<URI, Integer>();
                    for (var extmap : section.attributes(SdpAttribute.Extmap.class)) {
                        if (!isValidExtensionId(extmap.id())) {
                            continue;
                        }
                        owners.putIfAbsent(extmap.id(), extmap.uri());
                        ids.putIfAbsent(extmap.uri(), extmap.id());
                    }
                    section.mid().ifPresent(mid -> negotiated.put(mid, ids));
                }
            }
            boundExtensionIds.forEach(owners::putIfAbsent);
        }

        /// {@return the id the section `mid` of the offer gives the extension `uri`}
        ///
        /// @throws OperationErrorException if every id is taken
        int idOf(String mid, URI uri) {
            var kept = negotiated.getOrDefault(mid, Map.of()).get(uri);
            if (kept != null && uri.equals(owners.get(kept))) {
                return kept;
            }
            for (var entry : owners.entrySet()) {
                if (entry.getValue().equals(uri)) {
                    return entry.getKey();
                }
            }
            var preferred = extensionIds.get(uri);
            if (preferred != null && !owners.containsKey(preferred)) {
                owners.put(preferred, uri);
                return preferred;
            }
            for (var candidate = 1; candidate <= 255; candidate++) {
                if (candidate != 15 && !owners.containsKey(candidate)
                        && !extensionIds.containsValue(candidate)) {
                    owners.put(candidate, uri);
                    return candidate;
                }
            }
            for (var candidate = 1; candidate <= 255; candidate++) {
                if (candidate != 15 && !owners.containsKey(candidate)) {
                    owners.put(candidate, uri);
                    return candidate;
                }
            }
            throw new OperationErrorException("no header extension id left");
        }
    }

    /// {@return the ICE credentials of a description: those of its first section that has them}
    private static Optional<Negotiated.IceCredentials> iceCredentials(SessionDescription description) {
        for (var section : description.media()) {
            var ufrag = description.attribute(section, SdpAttribute.IceUfrag.class);
            var pwd = description.attribute(section, SdpAttribute.IcePwd.class);
            if (ufrag.isPresent() && pwd.isPresent()) {
                return Optional.of(new Negotiated.IceCredentials(ufrag.get().ufrag(), pwd.get().password()));
            }
        }
        return Optional.empty();
    }

    /// {@return the ids of the negotiated transports a remote description gives other ICE credentials than the
    /// current remote description, or `null` when it restarts ICE for every transport it keeps}
    ///
    /// Each negotiated transport is compared with the credentials the description gives the first of its sections it
    /// still has: a peer gives each of its transports credentials of its own, so the first section of the
    /// description may name another transport once the first one is gone, and a section that joined the BUNDLE group
    /// takes the group's.
    private Set<String> remoteIceRestarts(SessionDescription remote) {
        if (currentRemote == null) {
            return Set.of();
        }
        if (negotiated == null) {
            var previous = iceCredentials(currentRemote.sdp());
            var next = iceCredentials(remote);
            return previous.isPresent() && next.isPresent() && !previous.equals(next) ? null : Set.of();
        }
        var restarted = new HashSet<String>();
        var kept = 0;
        for (var transport : negotiated.transports()) {
            for (var mid : transport.mids()) {
                var section = remote.mediaByMid(mid).filter(candidate -> !candidate.isRejected());
                if (section.isEmpty()) {
                    continue;
                }
                var carrier = transportSection(remote, section.get());
                var ufrag = remote.attribute(carrier, SdpAttribute.IceUfrag.class).map(SdpAttribute.IceUfrag::ufrag);
                var pwd = remote.attribute(carrier, SdpAttribute.IcePwd.class).map(SdpAttribute.IcePwd::password);
                kept++;
                if (ufrag.isPresent() && pwd.isPresent() && !transport.remote()
                        .equals(new Negotiated.IceCredentials(ufrag.get(), pwd.get()))) {
                    restarted.add(transport.id());
                }
                break;
            }
        }
        return !restarted.isEmpty() && restarted.size() == kept ? null : restarted;
    }

    /// {@return the [#pinnedIce] of an answer that restarts ICE for `transports` alone: the current ones, with new
    /// credentials for each of `transports`; repeated calls give a transport the same new credentials until a
    /// description applies them}
    private Map<String, Negotiated.IceCredentials> pinsRestarting(Set<String> transports) {
        if (transports.isEmpty()) {
            return pinnedIce;
        }
        var pins = new HashMap<>(pinnedIce);
        for (var transport : transports) {
            var next = nextPinnedIce.get(transport);
            if (next == null || next.equals(localCredentials(transport))) {
                next = newCredentials();
                nextPinnedIce.put(transport, next);
            }
            pins.put(transport, next);
        }
        return Map.copyOf(pins);
    }

    /// {@return the ICE credentials the local transport `transport` runs with: its [#pinnedIce] entry, or those
    /// [#transportCredentials] draws from [#localIce]}
    private Negotiated.IceCredentials localCredentials(String transport) {
        var pinned = pinnedIce.get(transport);
        return pinned != null ? pinned : transportCredentials(localIce, transport);
    }

    /// {@return the credentials of the next local description: the current ones, unless `restart` asks for new ones
    /// or there are none yet; repeated calls return the same new credentials until a description applies them}
    private Negotiated.IceCredentials iceForNext(boolean restart) {
        if (!restart && localIce != null) {
            return localIce;
        }
        if (nextIce == null || nextIce.equals(localIce)) {
            nextIce = newCredentials();
        }
        return nextIce;
    }

    /// {@return fresh ICE credentials: a username fragment of [IceParameters#GENERATED_UFRAG_LENGTH] characters, long
    /// enough that agents sharing a mux never draw the same one, and a 24-character password}
    private Negotiated.IceCredentials newCredentials() {
        return new Negotiated.IceCredentials(randomToken(IceParameters.GENERATED_UFRAG_LENGTH), randomToken(24));
    }

    /// {@return the ICE credentials the local transport `transportId` runs with, drawn from `credentials`: a username
    /// fragment of [IceParameters#GENERATED_UFRAG_LENGTH] and a password of 24 ICE characters}
    ///
    /// RFC 9429 section 5.2.1 gives every section that is not bundle-only a unique set of ICE credentials, so a
    /// transport that runs alone because the answer refuses BUNDLE authenticates only the checks meant for it, and a
    /// trickled candidate's username fragment names one transport. Drawing each set from the description's
    /// credentials and the transport's id keeps a transport's credentials across descriptions until an ICE restart
    /// replaces `credentials`, without any state of its own: the password half of `credentials` is the secret the
    /// HMAC is keyed with.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    static Negotiated.IceCredentials transportCredentials(Negotiated.IceCredentials credentials, String transportId) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(credentials.password().getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            var context = (credentials.usernameFragment() + '\0' + transportId).getBytes(StandardCharsets.UTF_8);
            mac.update((byte) 'u');
            var ufrag = iceChars(mac.doFinal(context), IceParameters.GENERATED_UFRAG_LENGTH);
            mac.update((byte) 'p');
            var password = iceChars(mac.doFinal(context), 24);
            return new Negotiated.IceCredentials(ufrag, password);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HmacSHA256 is unavailable", exception);
        }
    }

    /// {@return the first `length` bytes of `bytes` as ICE characters, six bits each: the 64 characters of
    /// [#ICE_CHARS] make the mapping uniform}
    private static String iceChars(byte[] bytes, int length) {
        var builder = new StringBuilder(length);
        for (var index = 0; index < length; index++) {
            builder.append(ICE_CHARS.charAt(bytes[index] & 0x3F));
        }
        return builder.toString();
    }

    /// {@return `description` with the ICE credentials of each section replaced by those of the transport it runs on,
    /// drawn from `credentials` by [#transportCredentials]; `description` itself when every section already carries
    /// them}
    ///
    /// @param transportOf the transport each identification tag runs on
    /// @param drawn       the credentials already drawn, by transport id; the ones this call draws are added
    private static SessionDescription withTransportCredentials(SessionDescription description,
                                                               Map<String, String> transportOf,
                                                               Negotiated.IceCredentials credentials,
                                                               Map<String, Negotiated.IceCredentials> drawn) {
        List<MediaDescription> sections = null;
        var media = description.media();
        for (var position = 0; position < media.size(); position++) {
            var section = media.get(position);
            var transport = section.mid().map(transportOf::get).orElse(null);
            if (transport == null) {
                continue;
            }
            var own = drawn.computeIfAbsent(transport, id -> transportCredentials(credentials, id));
            var rewritten = withCredentials(section, own);
            if (rewritten != section) {
                if (sections == null) {
                    sections = new ArrayList<>(media);
                }
                sections.set(position, rewritten);
            }
        }
        return sections == null ? description : description.withMedia(sections);
    }

    /// {@return `section` with its `a=ice-ufrag` and `a=ice-pwd` lines carrying `own`; `section` itself when it has
    /// no `a=ice-ufrag` line or already carries them}
    private static MediaDescription withCredentials(MediaDescription section, Negotiated.IceCredentials own) {
        var lines = section.lines();
        var hasUfrag = false;
        var matches = true;
        for (var line : lines) {
            if (line.isAttribute("ice-ufrag")) {
                hasUfrag = true;
                matches &= carries(line, "ice-ufrag", own.usernameFragment());
            } else if (line.isAttribute("ice-pwd")) {
                matches &= carries(line, "ice-pwd", own.password());
            }
        }
        if (!hasUfrag || matches) {
            return section;
        }
        var updated = new ArrayList<SdpLine>(lines.size());
        for (var line : lines) {
            if (line.isAttribute("ice-ufrag")) {
                updated.add(new SdpAttribute.IceUfrag(own.usernameFragment()).toLine());
            } else if (line.isAttribute("ice-pwd")) {
                updated.add(new SdpAttribute.IcePwd(own.password()).toLine());
            } else {
                updated.add(line);
            }
        }
        return section.withLines(updated);
    }

    /// {@return whether the `a=` line `line`, an attribute named `name`, has exactly the value `value`}
    private static boolean carries(SdpLine line, String name, String value) {
        var text = line.value();
        return text.length() == name.length() + 1 + value.length()
                && text.regionMatches(name.length() + 1, value, 0, value.length());
    }

    /// {@return `length` random ICE characters}
    private String randomToken(int length) {
        var builder = new StringBuilder(length);
        for (var index = 0; index < length; index++) {
            builder.append(ICE_CHARS.charAt(random.nextInt(ICE_CHARS.length())));
        }
        return builder.toString();
    }

    /// {@return the parsed description}
    ///
    /// @throws OperationErrorException if the text is not a session description
    private static SessionDescription parse(String text) {
        try {
            return SessionDescription.parse(Objects.requireNonNull(text, "sdp cannot be null"));
        } catch (SdpFormatException exception) {
            throw new OperationErrorException("malformed session description: " + exception.getMessage(), exception);
        }
    }

    /// {@return whether a protocol is one of the DTLS-SRTP profiles, the only RTP profiles a peer connection offers}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
    /// @spec https://www.rfc-editor.org/rfc/rfc7850.html RFC 7850: Registering Values of the SDP 'proto' Field for Transporting RTP Media over TCP under Various RTP Profiles
    static boolean isDtlsSrtp(String protocol) {
        return DTLS_SRTP_PROTOCOLS.contains(protocol);
    }

    /// {@return whether a media section of a remote offer carries RTP keyed by DTLS-SRTP: a DTLS-SRTP profile, or a
    /// legacy `RTP/AVP`, `RTP/AVPF`, `RTP/SAVP` or `RTP/SAVPF` profile in a description that carries an
    /// `a=fingerprint`, at the session level or in any section (the transport section of a BUNDLE group), on a
    /// section that offers no SDES `a=crypto` keys}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html#section-5.1.3 RFC 9429 section 5.1.3: Profile Names and Interoperability
    static boolean isDtlsSrtp(SessionDescription description, MediaDescription section) {
        if (isDtlsSrtp(section.protocol())) {
            return true;
        }
        if (!LEGACY_RTP_PROTOCOLS.contains(section.protocol()) || section.hasAttribute("crypto")) {
            return false;
        }
        return !description.attributes(SdpAttribute.Fingerprint.class).isEmpty() || description.media().stream()
                .anyMatch(media -> !media.attributes(SdpAttribute.Fingerprint.class).isEmpty());
    }

    /// {@return whether this side can accept a media section of a remote offer: audio or video carried by
    /// DTLS-SRTP (see [#isDtlsSrtp(SessionDescription, MediaDescription)]), or the data section over SCTP; every other
    /// section is answered with port `0`}
    static boolean isSupported(SessionDescription description, MediaDescription section) {
        return section.media().equals("application") ? isSctp(section.protocol())
                : kindOf(section.media()).isPresent() && isDtlsSrtp(description, section);
    }

    /// {@return whether a section of a remote answer accepts what this side offers: audio or video over a DTLS-SRTP
    /// profile, the one every offer names and an answer echoes, or the data section over SCTP}
    static boolean isSupported(MediaDescription section) {
        return section.media().equals("application") ? isSctp(section.protocol())
                : kindOf(section.media()).isPresent() && isDtlsSrtp(section.protocol());
    }

    /// {@return the identification tag of the section that carries the transport of a BUNDLE group: the first
    /// section the group names that is present, not rejected, has a non-zero port and that this side can accept, or
    /// an empty optional when there is none}
    ///
    /// The validator of remote descriptions and the negotiation both read the tag from here, so a description the
    /// validator accepted always has the transport attributes the negotiation reads.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    static Optional<String> bundleTag(SessionDescription description, SdpAttribute.Group group) {
        for (var mid : group.mids()) {
            var section = description.mediaByMid(mid);
            if (section.isPresent() && !section.get().isRejected() && section.get().port() != 0
                    && isSupported(description, section.get())) {
                return Optional.of(mid);
            }
        }
        return Optional.empty();
    }

    /// {@return the section whose ICE and DTLS attributes apply to `section`: the section itself, unless it is in a
    /// BUNDLE group and carries no `a=ice-ufrag` (nor does the session level), in which case the BUNDLE tag of its
    /// group, when the group has one}
    ///
    /// RFC 9143 puts the transport attributes (ICE credentials, fingerprint, setup role, `a=tls-id`) and the
    /// identical ones (`a=rtcp-mux`) of a bundled transport only in the tagged section of an answer and of a
    /// subsequent offer; the other bundled sections leave them out and share the tag's transport.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    static MediaDescription transportSection(SessionDescription description, MediaDescription section) {
        var mid = section.mid();
        if (mid.isEmpty() || description.attribute(section, SdpAttribute.IceUfrag.class).isPresent()) {
            return section;
        }
        if (BUNDLE_INDEX.isBound() && BUNDLE_INDEX.get().description() == description) {
            return BUNDLE_INDEX.get().transportSection(mid.get()).orElse(section);
        }
        for (var group : description.bundleGroups()) {
            if (group.mids().contains(mid.get())) {
                return bundleTag(description, group).flatMap(description::mediaByMid).orElse(section);
            }
        }
        return section;
    }

    /// The BUNDLE index of the description whose answer is being written, which [#transportSection] reads instead of
    /// parsing the groups again for every section: without it an answer to `n` bundled sections parses the
    /// `a=group:BUNDLE` line, `n` tags long, once per section.
    private static final ScopedValue<BundleIndex> BUNDLE_INDEX = ScopedValue.newInstance();

    /// The BUNDLE groups of one description, parsed once, with the section that carries the transport of each
    /// bundled section.
    ///
    /// @param description the description
    /// @param groups      its BUNDLE groups, in order
    /// @param tags        the tagged section of each group that has one, by index in `groups`
    /// @param carriers    for each identification tag a group names, the index in `groups` of the first group that
    ///                    names it
    private record BundleIndex(SessionDescription description, List<SdpAttribute.Group> groups,
                               Map<Integer, MediaDescription> tags, Map<String, Integer> carriers) {
        /// {@return the index of `description`, built in time linear in its sections and tags}
        static BundleIndex of(SessionDescription description) {
            var byMid = new HashMap<String, MediaDescription>();
            for (var section : description.media()) {
                section.mid().ifPresent(mid -> byMid.putIfAbsent(mid, section));
            }
            var groups = description.bundleGroups();
            var tags = new HashMap<Integer, MediaDescription>();
            var carriers = new HashMap<String, Integer>();
            for (var position = 0; position < groups.size(); position++) {
                for (var mid : groups.get(position).mids()) {
                    carriers.putIfAbsent(mid, position);
                    var section = byMid.get(mid);
                    if (!tags.containsKey(position) && section != null && !section.isRejected()
                            && section.port() != 0 && isSupported(description, section)) {
                        tags.put(position, section);
                    }
                }
            }
            return new BundleIndex(description, groups, Map.copyOf(tags), Map.copyOf(carriers));
        }

        /// {@return the tagged section of `group`, one of [#groups()], as [JsepEngine#bundleTag] finds it}
        Optional<MediaDescription> tagSection(SdpAttribute.Group group) {
            return Optional.ofNullable(tags.get(groups.indexOf(group)));
        }

        /// {@return the tagged section of the first group that names `mid`, or an empty optional when no group names
        /// it or that group has no tag}
        Optional<MediaDescription> transportSection(String mid) {
            var position = carriers.get(mid);
            return position == null ? Optional.empty() : Optional.ofNullable(tags.get(position));
        }
    }

    /// {@return whether a protocol carries SCTP over DTLS}
    static boolean isSctp(String protocol) {
        return protocol.equals(SCTP_PROTOCOL) || protocol.equals("TCP/DTLS/SCTP") || protocol.equals(LEGACY_SCTP_PROTOCOL);
    }

    /// {@return the media kind of an `m=` media type}
    static Optional<MediaKind> kindOf(String media) {
        return switch (media) {
            case "audio" -> Optional.of(MediaKind.AUDIO);
            case "video" -> Optional.of(MediaKind.VIDEO);
            default -> Optional.empty();
        };
    }

    /// {@return the `m=` media type of a media kind}
    static String kindName(MediaKind kind) {
        return kind == MediaKind.AUDIO ? "audio" : "video";
    }

    /// {@return the SDP direction of a transceiver direction, `STOPPED` mapping to `inactive`}
    static MediaDirection toSdp(TransceiverDirection direction) {
        return MediaDirection.of(direction.sends(), direction.receives());
    }
}
