package com.github.auties00.parley.sdp;

import java.util.Map;

/// The attribute names each typed attribute record parses from, so a lookup of one type skips the lines of other
/// names without parsing them: a description's sections are searched by type for every identification tag, and
/// parsing each of their lines on every search made a remote description's processing quadratic in its sections.
final class SdpAttributeNames {
    /// The names each record type parses from; a type absent from it ([SdpAttribute.Other],
    /// [SdpAttribute.Invalid], a supertype) may come from any line.
    private static final Map<Class<?>, String[]> NAMES = Map.ofEntries(
            Map.entry(SdpAttribute.Rtpmap.class, new String[]{"rtpmap"}),
            Map.entry(SdpAttribute.Fmtp.class, new String[]{"fmtp"}),
            Map.entry(SdpAttribute.RtcpFb.class, new String[]{"rtcp-fb"}),
            Map.entry(SdpAttribute.Extmap.class, new String[]{"extmap"}),
            Map.entry(SdpAttribute.ExtmapAllowMixed.class, new String[]{"extmap-allow-mixed"}),
            Map.entry(SdpAttribute.Ssrc.class, new String[]{"ssrc"}),
            Map.entry(SdpAttribute.SsrcGroup.class, new String[]{"ssrc-group"}),
            Map.entry(SdpAttribute.Msid.class, new String[]{"msid"}),
            Map.entry(SdpAttribute.Mid.class, new String[]{"mid"}),
            Map.entry(SdpAttribute.Group.class, new String[]{"group"}),
            Map.entry(SdpAttribute.Rid.class, new String[]{"rid"}),
            Map.entry(SdpAttribute.Simulcast.class, new String[]{"simulcast"}),
            Map.entry(SdpAttribute.IceUfrag.class, new String[]{"ice-ufrag"}),
            Map.entry(SdpAttribute.IcePwd.class, new String[]{"ice-pwd"}),
            Map.entry(SdpAttribute.IceOptions.class, new String[]{"ice-options"}),
            Map.entry(SdpAttribute.IceLite.class, new String[]{"ice-lite"}),
            Map.entry(SdpAttribute.Candidate.class, new String[]{"candidate"}),
            Map.entry(SdpAttribute.EndOfCandidates.class, new String[]{"end-of-candidates"}),
            Map.entry(SdpAttribute.Fingerprint.class, new String[]{"fingerprint"}),
            Map.entry(SdpAttribute.Setup.class, new String[]{"setup"}),
            Map.entry(SdpAttribute.TlsId.class, new String[]{"tls-id"}),
            Map.entry(SdpAttribute.RtcpMux.class, new String[]{"rtcp-mux"}),
            Map.entry(SdpAttribute.RtcpMuxOnly.class, new String[]{"rtcp-mux-only"}),
            Map.entry(SdpAttribute.RtcpRsize.class, new String[]{"rtcp-rsize"}),
            Map.entry(SdpAttribute.Rtcp.class, new String[]{"rtcp"}),
            Map.entry(SdpAttribute.SctpPort.class, new String[]{"sctp-port"}),
            Map.entry(SdpAttribute.MaxMessageSize.class, new String[]{"max-message-size"}),
            Map.entry(SdpAttribute.Crypto.class, new String[]{"crypto"}),
            Map.entry(SdpAttribute.Cryptex.class, new String[]{"cryptex"}),
            Map.entry(SdpAttribute.Direction.class, new String[]{"sendrecv", "sendonly", "recvonly", "inactive"}),
            Map.entry(SdpAttribute.BundleOnly.class, new String[]{"bundle-only"}),
            Map.entry(SdpAttribute.Ptime.class, new String[]{"ptime"}),
            Map.entry(SdpAttribute.MaxPtime.class, new String[]{"maxptime"}),
            Map.entry(SdpAttribute.IcePacing.class, new String[]{"ice-pacing"}),
            Map.entry(SdpAttribute.RemoteCandidates.class, new String[]{"remote-candidates"}));

    private SdpAttributeNames() {
    }

    /// {@return whether an `a=` line may parse as an instance of `type`: its name is one `type` parses from, or
    /// `type` may come from any line}
    static boolean mayParseAs(SdpLine line, Class<?> type) {
        var names = NAMES.get(type);
        if (names == null) {
            return true;
        }
        for (var name : names) {
            if (line.hasAttributeName(name)) {
                return true;
            }
        }
        return false;
    }
}
