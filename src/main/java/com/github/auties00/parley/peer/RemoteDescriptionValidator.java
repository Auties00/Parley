package com.github.auties00.parley.peer;

import com.github.auties00.parley.bytes.CharScans;
import com.github.auties00.parley.dtls.DtlsFingerprint;
import com.github.auties00.parley.sdp.MediaDescription;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SessionDescription;
import com.github.auties00.parley.sdp.SetupRole;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/// Checks a remote description before it is applied.
///
/// A description fails with an [OperationErrorException] when it breaks the SDP grammar of an attribute the transports
/// need; lacks an identification tag, ICE credentials or a fingerprint with a supported hash function on a section that
/// carries or can come to carry a transport (a bundled section of an answer or of a subsequent offer other than the
/// BUNDLE tag shares the tag's, as RFC 8843 has it); maps one valid-range `a=extmap` id to two URIs, or gives one
/// extension two valid-range ids, within a section or across the RTP sections of a BUNDLE group; names a payload
/// type outside `0..127` (or, in an answer, in `64..95`, which RTCP multiplexing forbids); gives two live sections the
/// same `a=msid` stream and track id, which RFC 8830 section 2 does not permit; misuses BUNDLE; carries more
/// than [#MAX_MEDIA_SECTIONS] media sections; or, for an answer, accepts a section with an RTP profile other than
/// DTLS-SRTP. A description that does not use RTCP multiplexing (an RTP section that carries its own transport without
/// `a=rtcp-mux`, which the `require` policy refuses; a bundled section takes it from the tag), and an answer whose
/// sections do not match the pending offer, fail with an [InvalidAccessException]. A section of an offer that this side
/// cannot accept (another RTP profile, an unknown protocol or media type) is not checked further: the answer rejects it
/// with port `0`.
///
/// @implNote This implementation checks the transport attributes of every bundled section of an offer that could
/// become the BUNDLE tag, not only the first one, since the tag is the first section of the group this side accepts,
/// which the offer alone does not decide. [JsepEngine#bundleTag(SessionDescription, SdpAttribute.Group)] computes the
/// tag of an answer for both this check and the negotiation. JSEP sets no limit on the media sections of a
/// description, but each one this side accepts creates a transceiver and, unbundled, an ICE agent with its sockets and
/// TURN allocations, so a signaling peer could otherwise make one description exhaust the host: the bound is well
/// above what a conference of a few hundred tracks needs.
/// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
/// @spec https://www.rfc-editor.org/rfc/rfc8843.html RFC 8843: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
/// @spec https://www.rfc-editor.org/rfc/rfc8122.html RFC 8122: Connection-Oriented Media Transport over the Transport Layer Security (TLS) Protocol in the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
/// @spec https://www.rfc-editor.org/rfc/rfc8830.html RFC 8830: WebRTC MediaStream Identification in the Session Description Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
final class RemoteDescriptionValidator {
    /// The attributes whose malformed values make a description unusable.
    private static final Set<String> CRITICAL = Set.of("mid", "group", "ice-ufrag", "ice-pwd", "fingerprint",
            "setup", "sctp-port", "max-message-size");
    /// The most media sections a remote description may carry.
    static final int MAX_MEDIA_SECTIONS = 1024;
    /// The characters of an ICE username fragment or password.
    private static final String ICE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private RemoteDescriptionValidator() {
    }

    /// Validates a remote description.
    ///
    /// @param description the description
    /// @param type        its type
    /// @param localOffer  the pending local offer it answers, or `null` for an offer
    /// @param previous    the current local description, or `null` before the first exchange; an offer may not
    ///                    remove sections, nor rename one that neither side rejected
    /// @param peer        the current remote description, or `null` before the first exchange
    static void validate(SessionDescription description, JsepType type, SessionDescription localOffer,
                         SessionDescription previous, SessionDescription peer) {
        var lines = description.lines();
        if (lines.isEmpty() || lines.getFirst().type() != 'v' || !lines.getFirst().value().equals("0")
                || description.origin().isEmpty() || lines.stream().noneMatch(line -> line.type() == 's')
                || lines.stream().noneMatch(line -> line.type() == 't')) {
            throw new OperationErrorException("not a session description: it needs v=0 first, then o=, s= and t=");
        }
        if (description.media().size() > MAX_MEDIA_SECTIONS) {
            throw new OperationErrorException("the description has " + description.media().size()
                    + " media sections, more than the " + MAX_MEDIA_SECTIONS + " this side accepts");
        }
        if (localOffer != null && description.media().size() != localOffer.media().size()) {
            throw new InvalidAccessException("the answer has " + description.media().size()
                    + " media sections, the offer " + localOffer.media().size());
        }
        if (localOffer == null && previous != null) {
            var sections = previous.media();
            if (description.media().size() < sections.size()) {
                throw new OperationErrorException("a subsequent offer cannot remove media sections: it has "
                        + description.media().size() + ", the session " + sections.size());
            }
            for (var index = 0; index < sections.size(); index++) {
                var before = sections.get(index);
                var rejected = before.isRejected() || peer == null || index >= peer.media().size()
                        || peer.media().get(index).isRejected();
                if (!rejected && !before.mid().equals(description.media().get(index).mid())) {
                    throw new OperationErrorException("a subsequent offer changed the identification tag of media "
                            + "section " + index);
                }
            }
        }
        critical(description.typedAttributes(), "the session level");
        checkExtensionLevels(description);
        var mids = new HashSet<String>();
        var msids = new HashMap<String, Integer>();
        for (var index = 0; index < description.media().size(); index++) {
            var section = description.media().get(index);
            critical(section.typedAttributes(), "media section " + index);
            if (!section.isRejected()) {
                for (var msid : section.attributes(SdpAttribute.Msid.class)) {
                    if (msid.trackId().isEmpty()) {
                        continue;
                    }
                    var key = msid.streamId() + " " + msid.trackId().get();
                    var first = msids.putIfAbsent(key, index);
                    if (first != null && first != index) {
                        throw new OperationErrorException("media sections " + first + " and " + index
                                + " both carry a=msid:" + key);
                    }
                }
            }
            var mid = section.mid();
            if (mid.isEmpty() && !section.isRejected()) {
                throw new OperationErrorException("media section " + index + " has no a=mid");
            }
            if (mid.isPresent() && !mids.add(mid.get())) {
                throw new OperationErrorException("duplicate a=mid:" + mid.get());
            }
        }
        var answer = type != JsepType.OFFER;
        var grouped = new HashSet<String>();
        var tags = new HashSet<String>();
        for (var group : description.bundleGroups()) {
            for (var mid : group.mids()) {
                if (!mids.contains(mid)) {
                    throw new OperationErrorException("a=group:BUNDLE names an unknown a=mid:" + mid);
                }
                if (!grouped.add(mid)) {
                    throw new OperationErrorException("a=mid:" + mid + " is in two BUNDLE groups");
                }
            }
            JsepEngine.bundleTag(description, group).ifPresent(tags::add);
        }
        var negotiatedBundle = !answer && previous != null && peer != null
                ? negotiatedBundle(previous, peer) : Set.<String>of();
        for (var index = 0; index < description.media().size(); index++) {
            var section = description.media().get(index);
            var where = "media section " + index;
            if (answer && section.hasAttribute("bundle-only")) {
                throw new OperationErrorException(where + ": an answer cannot use a=bundle-only");
            }
            if (section.isRejected()) {
                continue;
            }
            if (answer ? !JsepEngine.isSupported(section) : !JsepEngine.isSupported(description, section)) {
                if (answer) {
                    throw new OperationErrorException(where + ": the answer accepts the unsupported profile "
                            + section.protocol());
                }
                continue;
            }
            var mid = section.mid().orElseThrow(() -> new OperationErrorException(where + " has no a=mid"));
            // RFC 8843 sections 7.1.3, 7.2 and 7.3: an unbundled section and the tagged section of a group carry
            // the group's transport and identical attributes; so does every bundled section of an offer with a port,
            // any of which may become the tag, except in a subsequent offer, whose sections in the negotiated group
            // share the tagged section's port and leave those attributes to it
            var ownsTransport = !grouped.contains(mid) || tags.contains(mid)
                    || (!answer && section.port() != 0 && !negotiatedBundle.contains(mid));
            if (JsepEngine.isDtlsSrtp(description, section)) {
                if (ownsTransport && !section.hasAttribute("rtcp-mux")) {
                    throw new InvalidAccessException(where + " lacks a=rtcp-mux, which the require policy needs");
                }
                checkPayloadTypes(section, where, answer);
                checkExtensionIds(description, section, where);
            }
            if (ownsTransport || section.hasAttribute("ice-ufrag")) {
                checkTransport(description, section, where, answer, ownsTransport);
            }
        }
        checkBundledExtensionIds(description, answer);
        if (localOffer != null) {
            checkAnswersOffer(description, localOffer);
        }
    }

    /// Fails for a BUNDLE group, or an unbundled section, whose live RTP sections give one extension two valid-range
    /// `a=extmap` ids or one valid-range id to two extensions.
    ///
    /// The sections of a BUNDLE group share one RTP session, whose header extension map holds one id per extension
    /// and one extension per id, so a group that breaks either rule could be negotiated but never carry media. Rejected
    /// sections, sections of another protocol and the sections of an offer this side cannot accept are left out, as
    /// they carry no RTP session.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9143.html RFC 9143: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    private static void checkBundledExtensionIds(SessionDescription description, boolean answer) {
        // One pass over the sections, each put in the list of its BUNDLE group or in one of its own, so a
        // description of many sections is checked in linear time
        var groupOf = new HashMap<String, List<MediaDescription>>();
        var groups = new ArrayList<List<MediaDescription>>();
        for (var group : description.bundleGroups()) {
            var sections = new ArrayList<MediaDescription>();
            groups.add(sections);
            for (var mid : group.mids()) {
                groupOf.putIfAbsent(mid, sections);
            }
        }
        for (var section : description.media()) {
            var sections = section.mid().map(groupOf::get).orElse(null);
            if (sections != null) {
                sections.add(section);
            } else {
                groups.add(List.of(section));
            }
        }
        for (var sections : groups) {
            var uris = new HashMap<Integer, URI>();
            var ids = new HashMap<URI, Integer>();
            for (var section : sections) {
                if (section.isRejected() || !JsepEngine.isDtlsSrtp(description, section)
                        || (!answer && !JsepEngine.isSupported(description, section))) {
                    continue;
                }
                for (var extmap : JsepEngine.extmaps(description, section)) {
                    if (!JsepEngine.isValidExtensionId(extmap.id())) {
                        continue;
                    }
                    var uri = uris.putIfAbsent(extmap.id(), extmap.uri());
                    if (uri != null && !uri.equals(extmap.uri())) {
                        throw new OperationErrorException("a=extmap id " + extmap.id() + " names " + uri + " and "
                                + extmap.uri() + " in sections that share an RTP session");
                    }
                    var id = ids.putIfAbsent(extmap.uri(), extmap.id());
                    if (id != null && id != extmap.id()) {
                        throw new OperationErrorException("the extension " + extmap.uri() + " has the a=extmap ids "
                                + id + " and " + extmap.id() + " in sections that share an RTP session");
                    }
                }
            }
        }
    }

    /// {@return the identification tags the current exchange bundled: those in a BUNDLE group of both the current
    /// local and the current remote description, the second of which answered the first or was answered by it}
    private static Set<String> negotiatedBundle(SessionDescription local, SessionDescription remote) {
        var result = new HashSet<String>();
        local.bundleGroups().forEach(group -> result.addAll(group.mids()));
        var remoteGrouped = new HashSet<String>();
        remote.bundleGroups().forEach(group -> remoteGrouped.addAll(group.mids()));
        result.retainAll(remoteGrouped);
        return result;
    }

    /// Fails for a malformed attribute the transports need.
    private static void critical(List<SdpAttribute> attributes, String where) {
        for (var attribute : attributes) {
            if (attribute instanceof SdpAttribute.Invalid invalid && CRITICAL.contains(invalid.name())) {
                throw new OperationErrorException(where + ": malformed a=" + invalid.name() + " (" + invalid.reason()
                        + ")");
            }
        }
    }

    /// Fails for an RTP format that is not a payload type in `0..127`, and for an answer that accepts a payload type
    /// in `64..95`, which RTCP multiplexing forbids; an offer may list one, which the answer leaves out.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
    /// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
    private static void checkPayloadTypes(MediaDescription section, String where, boolean answer) {
        for (var format : section.formats()) {
            if (!CharScans.isDecimalDigits(format)) {
                throw new OperationErrorException(where + ": the RTP format " + format + " is not a payload type");
            }
            int payloadType;
            try {
                payloadType = Integer.parseInt(format);
            } catch (NumberFormatException exception) {
                throw new OperationErrorException(where + ": the RTP format " + format + " is not a payload type");
            }
            if (payloadType < 0 || payloadType > 127) {
                throw new OperationErrorException(where + ": payload type " + payloadType + " is outside 0..127");
            }
            if (answer && JsepEngine.collidesWithRtcp(payloadType)) {
                throw new OperationErrorException(where + ": payload type " + payloadType + " is in 64..95, which "
                        + "RTCP multiplexing cannot tell apart from RTCP");
            }
        }
    }

    /// Fails for a valid-range `a=extmap` id that applies to the section twice, even with one URI (RFC 8285 section 6
    /// lets a media section use each id once); the section's extensions are its own or, when it lists none, those of
    /// the session level.
    ///
    /// An id of the extended range `4096..4351` may name several alternatives in an offer, of which the answer
    /// selects at most one, and in an answer it names an extension that cannot be used, so the check leaves it out.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    private static void checkExtensionIds(SessionDescription description, MediaDescription section, String where) {
        Map<Integer, URI> local = new HashMap<>();
        for (var extmap : JsepEngine.extmaps(description, section)) {
            if (!JsepEngine.isValidExtensionId(extmap.id())) {
                continue;
            }
            var previous = local.putIfAbsent(extmap.id(), extmap.uri());
            if (previous != null) {
                throw new OperationErrorException(where + ": a=extmap id " + extmap.id() + " is listed twice");
            }
        }
    }

    /// Fails for a description that lists `a=extmap` lines at the session level and in a media section.
    ///
    /// An extension map at the session level applies to every media section, so a section that also lists its own
    /// would hold two maps for one RTP session; such a description is refused, never merged.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    private static void checkExtensionLevels(SessionDescription description) {
        if (description.attributes(SdpAttribute.Extmap.class).isEmpty()) {
            return;
        }
        for (var index = 0; index < description.media().size(); index++) {
            if (!description.media().get(index).attributes(SdpAttribute.Extmap.class).isEmpty()) {
                throw new OperationErrorException("media section " + index + " lists a=extmap lines although the"
                        + " session level lists its own");
            }
        }
    }

    /// Checks the ICE and DTLS attributes of a section that carries or can come to carry a transport, or that lists
    /// ICE credentials although it shares the tagged section's transport.
    ///
    /// A section that shares the tag's transport (`owns` false) needs no fingerprint of its own: the tag's
    /// certificate secures it, so a peer that repeats only the ICE credentials there, as Chrome 158 does in an answer
    /// to an offer that leaves the transport attributes to the tag, is not refused.
    private static void checkTransport(SessionDescription description, MediaDescription section, String where,
                                       boolean answer, boolean owns) {
        var ufrag = description.attribute(section, SdpAttribute.IceUfrag.class)
                .orElseThrow(() -> new OperationErrorException(where + " lacks a=ice-ufrag"));
        var pwd = description.attribute(section, SdpAttribute.IcePwd.class)
                .orElseThrow(() -> new OperationErrorException(where + " lacks a=ice-pwd"));
        if (!iceToken(ufrag.ufrag(), 4) || !iceToken(pwd.password(), 22)) {
            throw new OperationErrorException(where + ": malformed ICE credentials");
        }
        var fingerprints = section.attributes(SdpAttribute.Fingerprint.class);
        if (fingerprints.isEmpty()) {
            fingerprints = description.attributes(SdpAttribute.Fingerprint.class);
        }
        if (fingerprints.isEmpty() && owns) {
            throw new OperationErrorException(where + " lacks a=fingerprint");
        }
        if (!fingerprints.isEmpty() && fingerprints.stream().noneMatch(RemoteDescriptionValidator::supported)) {
            throw new OperationErrorException(where + ": no a=fingerprint uses a supported hash function");
        }
        var setup = description.attribute(section, SdpAttribute.Setup.class).map(SdpAttribute.Setup::role);
        if (answer && setup.isPresent() && setup.get() != SetupRole.ACTIVE && setup.get() != SetupRole.PASSIVE) {
            throw new OperationErrorException(where + ": an answer must use a=setup:active or passive");
        }
        if (setup.isPresent() && setup.get() == SetupRole.HOLDCONN) {
            throw new OperationErrorException(where + ": a=setup:holdconn is not supported");
        }
    }

    /// {@return whether the DTLS stack can verify a certificate against a fingerprint: its hash function is
    /// supported and its digest has that function's length}
    private static boolean supported(SdpAttribute.Fingerprint fingerprint) {
        return DtlsFingerprint.tryOf(fingerprint).isPresent();
    }

    /// {@return whether `value` is 4 (or `min`) to 256 ICE characters}
    private static boolean iceToken(String value, int min) {
        if (value.length() < min || value.length() > 256) {
            return false;
        }
        for (var index = 0; index < value.length(); index++) {
            if (ICE_CHARS.indexOf(value.charAt(index)) < 0) {
                return false;
            }
        }
        return true;
    }

    /// Checks that an answer whose section count matches the offer's has the sections of the offer, in order.
    private static void checkAnswersOffer(SessionDescription answer, SessionDescription offer) {
        for (var index = 0; index < offer.media().size(); index++) {
            var offered = offer.media().get(index);
            var answered = answer.media().get(index);
            if (!offered.media().equals(answered.media())) {
                throw new InvalidAccessException("media section " + index + " changed its media type");
            }
            if (!answered.isRejected() && !offered.mid().equals(answered.mid())) {
                throw new InvalidAccessException("media section " + index + " changed its a=mid");
            }
        }
        var offeredGroups = new HashSet<String>();
        offer.bundleGroups().forEach(group -> offeredGroups.addAll(group.mids()));
        for (var group : answer.bundleGroups()) {
            for (var mid : group.mids()) {
                if (!offeredGroups.contains(mid)) {
                    throw new InvalidAccessException("the answer bundles a=mid:" + mid + ", which the offer did not");
                }
            }
        }
    }
}
