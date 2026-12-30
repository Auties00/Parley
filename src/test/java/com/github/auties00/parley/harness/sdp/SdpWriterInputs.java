package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceTcpType;
import com.github.auties00.parley.sdp.MediaDirection;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SetupRole;
import com.github.auties00.srtp.SrtpCryptoSuite;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.Supplier;

/// The values the writer check gives Parley's line writers: for each typed attribute record and for `IceCandidate`,
/// component values at and around the bounds the defining RFC's grammar sets (`4*256ice-char` of a ufrag,
/// `1*64token-char` of an msid id, `1*5DIGIT` of an SCTP port, ...), each built through the record's own constructor.
///
/// A value the constructor refuses is not written, and the check records it as rejected; every value it accepts must
/// be written as a line the RFC grammar accepts, since every record "validates its components on construction and
/// throws IllegalArgumentException for a value its grammar rejects".
final class SdpWriterInputs {
    private SdpWriterInputs() {
    }

    /// One input: what it builds, and the line it writes, which throws [IllegalArgumentException] when the record
    /// refuses the value.
    record Input(String id, Supplier<String> line) {
    }

    private static String repeat(String unit, int count) {
        return unit.repeat(count);
    }

    /// {@return every input, in a fixed order}
    static List<Input> all() {
        var inputs = new ArrayList<Input>();
        attributes(inputs);
        candidates(inputs);
        return List.copyOf(inputs);
    }

    private static void add(List<Input> inputs, String id, Supplier<SdpAttribute> attribute) {
        inputs.add(new Input(id, () -> attribute.get().toLine().toString()));
    }

    private static void attributes(List<Input> inputs) {
        for (var pt : List.of(-1, 0, 96, 127, 128)) {
            for (var clock : List.of(0, 1, 8000, 90000, Integer.MAX_VALUE)) {
                add(inputs, "rtpmap pt=" + pt + " clock=" + clock,
                        () -> new SdpAttribute.Rtpmap(pt, "opus", clock, OptionalInt.of(2)));
            }
        }
        for (var name : List.of("opus", "H264", "telephone-event", "x.y_z+1", "a b", "", "a/b")) {
            add(inputs, "rtpmap encoding=" + name, () -> new SdpAttribute.Rtpmap(111, name, 48000, OptionalInt.empty()));
        }
        for (var channels : List.of(0, 1, 2, 8)) {
            add(inputs, "rtpmap channels=" + channels,
                    () -> new SdpAttribute.Rtpmap(111, "opus", 48000, OptionalInt.of(channels)));
        }
        for (var parameters : List.of("minptime=10;useinbandfec=1", "0-16", "a", " a", "", "apt=96 x")) {
            add(inputs, "fmtp parameters='" + parameters + "'", () -> new SdpAttribute.Fmtp(111, parameters));
        }
        var ordered = new LinkedHashMap<String, String>();
        ordered.put("profile-level-id", "42e01f");
        ordered.put("packetization-mode", "1");
        add(inputs, "fmtp of map", () -> SdpAttribute.Fmtp.of(102, ordered));
        for (var pt : List.of(OptionalInt.empty(), OptionalInt.of(96))) {
            for (var type : List.of("nack", "ack", "ccm", "goog-remb", "transport-cc", "trr-int", "a b")) {
                for (var parameter : List.of(Optional.<String>empty(), Optional.of("pli"), Optional.of("fir"),
                        Optional.of("100"), Optional.of("app x y"))) {
                    add(inputs, "rtcp-fb pt=" + pt + " " + type + " " + parameter.orElse("-"),
                            () -> new SdpAttribute.RtcpFb(pt, type, parameter));
                }
            }
        }
        for (var id : List.of(0, 1, 14, 15, 255, 256, 4096, 4351, 4352)) {
            for (var direction : List.of(Optional.<MediaDirection>empty(), Optional.of(MediaDirection.SENDRECV),
                    Optional.of(MediaDirection.INACTIVE))) {
                add(inputs, "extmap id=" + id + " direction=" + direction.map(MediaDirection::sdpName).orElse("-"),
                        () -> new SdpAttribute.Extmap(id, direction,
                                URI.create("urn:ietf:params:rtp-hdrext:sdes:mid"), Optional.empty()));
            }
        }
        for (var uri : List.of("http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
                "urn:ietf:params:rtp-hdrext:ssrc-audio-level", "urn:3gpp:video-orientation",
                "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension")) {
            for (var attributes : List.of(Optional.<String>empty(), Optional.of("vad=on"), Optional.of("a b"))) {
                add(inputs, "extmap uri=" + uri + " attributes=" + attributes.orElse("-"),
                        () -> new SdpAttribute.Extmap(3, Optional.empty(), URI.create(uri), attributes));
            }
        }
        for (var ssrc : List.of(-1L, 0L, 1L, 4294967295L, 4294967296L)) {
            for (var value : List.of(Optional.<String>empty(), Optional.of("4TOk42mSjXCkVIa6"),
                    Optional.of("stream track"))) {
                add(inputs, "ssrc " + ssrc + " cname=" + value.orElse("-"),
                        () -> new SdpAttribute.Ssrc(ssrc, "cname", value));
            }
        }
        for (var semantics : List.of("FID", "SIM", "FEC-FR", "a b")) {
            for (var ssrcs : List.of(List.<Long>of(), List.of(1L, 2L), List.of(0L))) {
                add(inputs, "ssrc-group " + semantics + " " + ssrcs,
                        () -> new SdpAttribute.SsrcGroup(semantics, ssrcs));
            }
        }
        var streams = List.of("-", "a", "{6d2f0c8e-aa}", repeat("s", 64), repeat("s", 65), "a b", "");
        var tracks = List.of(Optional.<String>empty(), Optional.of("t"), Optional.of(repeat("t", 64)),
                Optional.of(repeat("t", 65)));
        for (var i = 0; i < streams.size(); i++) {
            for (var j = 0; j < tracks.size(); j++) {
                var stream = streams.get(i);
                var track = tracks.get(j);
                add(inputs, "msid stream#" + i + " (" + stream.length() + " chars) track#" + j,
                        () -> new SdpAttribute.Msid(stream, track));
            }
        }
        for (var mid : List.of("0", "audio", repeat("m", 16), repeat("m", 17), "a b", "", "\u00e9")) {
            add(inputs, "mid length=" + mid.length() + " '" + mid + "'", () -> new SdpAttribute.Mid(mid));
        }
        for (var mids : List.of(List.<String>of(), List.of("0"), List.of("0", "1", "2"))) {
            add(inputs, "group BUNDLE " + mids, () -> new SdpAttribute.Group("BUNDLE", mids));
        }
        for (var id : List.of("q", "h1", "a-b", "a_b", repeat("r", 255), repeat("r", 256), "")) {
            for (var direction : SdpAttribute.Rid.Direction.values()) {
                add(inputs, "rid id=" + id.length() + ":" + (id.isEmpty() ? "" : id.substring(0, Math.min(3, id.length())))
                        + " " + direction.sdpName(), () -> new SdpAttribute.Rid(id, direction, List.of(), Map.of()));
            }
        }
        var restrictions = new LinkedHashMap<String, String>();
        restrictions.put("max-width", "1280");
        restrictions.put("max-fps", "");
        for (var pts : List.of(List.<Integer>of(), List.of(96), List.of(96, 97))) {
            for (var restriction : List.of(Map.<String, String>of(), Map.copyOf(Map.of("max-br", "64000")),
                    restrictions)) {
                add(inputs, "rid pts=" + pts + " restrictions=" + restriction,
                        () -> new SdpAttribute.Rid("q", SdpAttribute.Rid.Direction.SEND, pts, restriction));
            }
        }
        for (var rids : List.of(List.of("q"), List.of("q", "h", "f"), List.of("a-b"), List.of("1"))) {
            add(inputs, "simulcast sending " + rids, () -> SdpAttribute.Simulcast.sending(rids));
        }
        var paused = List.of(List.of(new SdpAttribute.Simulcast.Stream("q", true),
                new SdpAttribute.Simulcast.Stream("h", false)));
        add(inputs, "simulcast paused alternative", () -> new SdpAttribute.Simulcast(paused, List.of()));
        add(inputs, "simulcast receive", () -> new SdpAttribute.Simulcast(List.of(),
                List.of(List.of(new SdpAttribute.Simulcast.Stream("r1", false)))));
        var ufrags = List.of("abc", "abcd", "a+/b", repeat("u", 256), repeat("u", 257), "ab-c", "");
        for (var i = 0; i < ufrags.size(); i++) {
            var ufrag = ufrags.get(i);
            add(inputs, "ice-ufrag #" + i + " length=" + ufrag.length(), () -> new SdpAttribute.IceUfrag(ufrag));
        }
        var passwords = List.of(repeat("p", 21), repeat("p", 22), repeat("p", 256), repeat("p", 257),
                repeat("p", 21) + "-");
        for (var i = 0; i < passwords.size(); i++) {
            var password = passwords.get(i);
            add(inputs, "ice-pwd #" + i + " length=" + password.length(), () -> new SdpAttribute.IcePwd(password));
        }
        for (var options : List.of(List.<String>of(), List.of("trickle"), List.of("trickle", "ice2"),
                List.of("renomination"), List.of("a-b"))) {
            add(inputs, "ice-options " + options, () -> new SdpAttribute.IceOptions(options));
        }
        for (var length : List.of(1, 20, 32, 48, 64)) {
            for (var hash : List.of("sha-1", "sha-256", "SHA-256", "sha-512", "md5")) {
                add(inputs, "fingerprint " + hash + " of " + length + " bytes",
                        () -> SdpAttribute.Fingerprint.of(hash, new byte[length]));
            }
        }
        add(inputs, "fingerprint lowercase text", () -> new SdpAttribute.Fingerprint("sha-256", "ab:cd:ef"));
        for (var role : SetupRole.values()) {
            add(inputs, "setup " + role, () -> new SdpAttribute.Setup(role));
        }
        var ids = List.of(repeat("t", 19), repeat("t", 20), repeat("t", 255), repeat("t", 256),
                "abc+/-_" + repeat("x", 13), repeat("t", 19) + ".");
        for (var i = 0; i < ids.size(); i++) {
            var id = ids.get(i);
            add(inputs, "tls-id #" + i + " length=" + id.length(), () -> new SdpAttribute.TlsId(id));
        }
        for (var port : List.of(-1, 0, 9, 65535, 65536)) {
            for (var connection : List.of(Optional.<String>empty(), Optional.of("IN IP4 0.0.0.0"),
                    Optional.of("IN IP6 ::"))) {
                add(inputs, "rtcp " + port + " " + connection.orElse("-"), () -> new SdpAttribute.Rtcp(port, connection));
            }
            add(inputs, "sctp-port " + port, () -> new SdpAttribute.SctpPort(port));
        }
        for (var size : List.of(-1L, 0L, 65536L, 262144L, Long.MAX_VALUE)) {
            add(inputs, "max-message-size " + size, () -> new SdpAttribute.MaxMessageSize(size));
        }
        for (var suite : SrtpCryptoSuite.values()) {
            for (var tag : List.of(-1, 0, 1, 999999999, 1000000000)) {
                add(inputs, "crypto " + suite + " tag=" + tag,
                        () -> new SdpAttribute.Crypto(SdesCrypto.generate(tag, suite)));
            }
        }
        for (var milliseconds : List.of(-1, 0, 1, 20, 120)) {
            add(inputs, "ptime " + milliseconds, () -> new SdpAttribute.Ptime(milliseconds));
            add(inputs, "maxptime " + milliseconds, () -> new SdpAttribute.MaxPtime(milliseconds));
        }
        for (var pacing : List.of(-1L, 0L, 50L, 9999999999L, 10000000000L)) {
            add(inputs, "ice-pacing " + pacing, () -> new SdpAttribute.IcePacing(pacing));
        }
        for (var address : List.of("192.0.2.1", "2001:db8::1", "host.example")) {
            for (var component : List.of(0, 1, 256, 257)) {
                add(inputs, "remote-candidates " + component + " " + address,
                        () -> new SdpAttribute.RemoteCandidates(List.of(
                                new SdpAttribute.RemoteCandidates.RemoteCandidate(component, address, 9))));
            }
        }
        for (var direction : MediaDirection.values()) {
            add(inputs, "direction " + direction, () -> new SdpAttribute.Direction(direction));
        }
        add(inputs, "extmap-allow-mixed", SdpAttribute.ExtmapAllowMixed::new);
        add(inputs, "ice-lite", SdpAttribute.IceLite::new);
        add(inputs, "end-of-candidates", SdpAttribute.EndOfCandidates::new);
        add(inputs, "rtcp-mux", SdpAttribute.RtcpMux::new);
        add(inputs, "rtcp-mux-only", SdpAttribute.RtcpMuxOnly::new);
        add(inputs, "rtcp-rsize", SdpAttribute.RtcpRsize::new);
        add(inputs, "cryptex", SdpAttribute.Cryptex::new);
        add(inputs, "bundle-only", SdpAttribute.BundleOnly::new);
    }

    private static void candidates(List<Input> inputs) {
        var addresses = List.of("192.0.2.10", "2001:db8::10", "0f2d6a3e-1b5c-4d6e-8f7a-9b0c1d2e3f40.local");
        for (var type : IceCandidateType.values()) {
            for (var protocol : List.of(IceProtocol.UDP, IceProtocol.TCP)) {
                for (var tcpType : protocol == IceProtocol.TCP ? List.of(IceTcpType.values())
                        : List.<IceTcpType>of()) {
                    candidateInputs(inputs, addresses, type, protocol, Optional.of(tcpType));
                }
                if (protocol == IceProtocol.UDP) {
                    candidateInputs(inputs, addresses, type, protocol, Optional.empty());
                }
            }
        }
        for (var foundation : List.of("1", "a+/B", "12345678901234567890123456789012",
                "123456789012345678901234567890123")) {
            inputs.add(new Input("candidate foundation length=" + foundation.length(), () -> new IceCandidate(foundation,
                    1, IceProtocol.UDP, 2122260223L, "192.0.2.10", 50000, IceCandidateType.HOST, Optional.empty(),
                    Optional.empty(), Optional.empty(), Optional.empty()).toSdp()));
        }
        for (var component : List.of(1, 2, 256)) {
            for (var priority : List.of(0L, 1L, 2147483647L, 2147483648L, 4294967295L)) {
                inputs.add(new Input("candidate component=" + component + " priority=" + priority,
                        () -> new IceCandidate("1", component, IceProtocol.UDP, priority, "192.0.2.10", 50000,
                                IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(),
                                Optional.empty()).toSdp()));
            }
        }
    }

    private static void candidateInputs(List<Input> inputs, List<String> addresses, IceCandidateType type,
                                        IceProtocol protocol, Optional<IceTcpType> tcpType) {
        for (var address : addresses) {
            // an mDNS name stands only for a host candidate's own address
            if (address.endsWith(".local") && type != IceCandidateType.HOST) {
                continue;
            }
            for (var ufrag : List.of(Optional.<String>empty(), Optional.of("ZpRX"))) {
                // RFC 8839 section 5.1: a reflexive or relayed candidate carries raddr and rport, a host one neither
                Optional<InetSocketAddress> related = type == IceCandidateType.HOST ? Optional.empty()
                        : Optional.of(new InetSocketAddress(InetAddress.ofLiteral(address.contains(":")
                        ? "2001:db8::20" : "198.51.100.20"), 40000));
                // RFC 6544 section 4.5: an active TCP candidate's port is 9
                var port = tcpType.filter(value -> value == IceTcpType.ACTIVE).isPresent() ? 9 : 50000;
                inputs.add(new Input("candidate " + type.value() + " " + protocol.value()
                        + tcpType.map(value -> " " + value.value()).orElse("") + " " + address
                        + ufrag.map(value -> " ufrag").orElse(""), () -> new IceCandidate("4", 1, protocol,
                        1677729535L, address, port, type, tcpType, related, ufrag, Optional.empty()).toSdp()));
            }
        }
    }
}
