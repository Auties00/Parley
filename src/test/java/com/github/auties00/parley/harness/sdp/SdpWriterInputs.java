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
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/// The values the writer check gives Parley's line writers: for each typed attribute record and for `IceCandidate`,
/// component values at and around the bounds the defining RFC's grammar sets (`4*256ice-char` of a ufrag,
/// `1*64token-char` of an msid id, `1*5DIGIT` of an SCTP port, ...), each built through the record's own constructor.
///
/// Each input also carries what it stands for, written by the harness from the values alone: the line the RFC's
/// syntax gives those values (`intended`) and the fields [SecondSdpReader] must read from a line that carries them
/// (`expected`, in its conventions: numbers in decimal, keywords in lower case, a fingerprint in upper case, a key in
/// hexadecimal). The check reads what Parley writes back with the second reader and compares it with `expected`, and
/// judges a value the record refuses by whether the RFC grammar accepts `intended` and reads `expected` from it.
final class SdpWriterInputs {
    private SdpWriterInputs() {
    }

    /// One input.
    ///
    /// @param id       what it builds
    /// @param intended the line the RFC's syntax writes for the values
    /// @param expected the fields the second reader must read from a line carrying the values
    /// @param line     the line Parley writes, which throws [IllegalArgumentException] when the record refuses the
    ///                 value
    record Input(String id, String intended, Map<String, String> expected, Supplier<String> line) {
    }

    private static String repeat(String unit, int count) {
        return unit.repeat(count);
    }

    /// {@return the fields named and valued in turn}
    private static Map<String, String> fields(String... namesAndValues) {
        var fields = new LinkedHashMap<String, String>();
        for (var i = 0; i < namesAndValues.length; i += 2) {
            fields.put(namesAndValues[i], namesAndValues[i + 1]);
        }
        return Collections.unmodifiableMap(fields);
    }

    /// {@return every input, in a fixed order}
    static List<Input> all() {
        var inputs = new ArrayList<Input>();
        attributes(inputs);
        candidates(inputs);
        return List.copyOf(inputs);
    }

    private static void add(List<Input> inputs, String id, String intended, Map<String, String> expected,
                            Supplier<SdpAttribute> attribute) {
        inputs.add(new Input(id, intended, expected, () -> attribute.get().toLine().toString()));
    }

    private static String keyword(MediaDirection direction) {
        return ParleySdpReading.keyword(direction);
    }

    private static void attributes(List<Input> inputs) {
        for (var pt : List.of(-1, 0, 96, 127, 128)) {
            for (var clock : List.of(0, 1, 8000, 90000, Integer.MAX_VALUE)) {
                add(inputs, "rtpmap pt=" + pt + " clock=" + clock, "a=rtpmap:" + pt + " opus/" + clock + "/2",
                        fields("pt", "" + pt, "encoding", "opus", "clock", "" + clock, "channels", "2"),
                        () -> new SdpAttribute.Rtpmap(pt, "opus", clock, OptionalInt.of(2)));
            }
        }
        for (var name : List.of("opus", "H264", "telephone-event", "x.y_z+1", "a b", "", "a/b")) {
            add(inputs, "rtpmap encoding=" + name, "a=rtpmap:111 " + name + "/48000",
                    fields("pt", "111", "encoding", name, "clock", "48000", "channels", ""),
                    () -> new SdpAttribute.Rtpmap(111, name, 48000, OptionalInt.empty()));
        }
        for (var channels : List.of(0, 1, 2, 8)) {
            add(inputs, "rtpmap channels=" + channels, "a=rtpmap:111 opus/48000/" + channels,
                    fields("pt", "111", "encoding", "opus", "clock", "48000", "channels", "" + channels),
                    () -> new SdpAttribute.Rtpmap(111, "opus", 48000, OptionalInt.of(channels)));
        }
        for (var parameters : List.of("minptime=10;useinbandfec=1", "0-16", "a", " a", "", "apt=96 x")) {
            add(inputs, "fmtp parameters='" + parameters + "'", "a=fmtp:111 " + parameters,
                    fields("pt", "111", "parameters", parameters), () -> new SdpAttribute.Fmtp(111, parameters));
        }
        var ordered = new LinkedHashMap<String, String>();
        ordered.put("profile-level-id", "42e01f");
        ordered.put("packetization-mode", "1");
        // RFC 6184 section 8.2.1 (and every media type registration after RFC 4855) writes the parameters as
        // name=value pairs separated by semicolons, in the order given
        add(inputs, "fmtp of map", "a=fmtp:102 profile-level-id=42e01f;packetization-mode=1",
                fields("pt", "102", "parameters", "profile-level-id=42e01f;packetization-mode=1"),
                () -> SdpAttribute.Fmtp.of(102, ordered));
        for (var pt : List.of(OptionalInt.empty(), OptionalInt.of(96))) {
            for (var type : List.of("nack", "ack", "ccm", "goog-remb", "transport-cc", "trr-int", "a b")) {
                for (var parameter : List.of(Optional.<String>empty(), Optional.of("pli"), Optional.of("fir"),
                        Optional.of("100"), Optional.of("app x y"))) {
                    var payload = pt.isPresent() ? Integer.toString(pt.getAsInt()) : "*";
                    add(inputs, "rtcp-fb pt=" + pt + " " + type + " " + parameter.orElse("-"),
                            "a=rtcp-fb:" + payload + " " + type + parameter.map(value -> " " + value).orElse(""),
                            fields("pt", payload, "type", type, "parameter", parameter.orElse("")),
                            () -> new SdpAttribute.RtcpFb(pt, type, parameter));
                }
            }
        }
        for (var id : List.of(0, 1, 14, 15, 255, 256, 4096, 4351, 4352)) {
            for (var direction : List.of(Optional.<MediaDirection>empty(), Optional.of(MediaDirection.SENDRECV),
                    Optional.of(MediaDirection.INACTIVE))) {
                var uri = "urn:ietf:params:rtp-hdrext:sdes:mid";
                add(inputs, "extmap id=" + id + " direction=" + direction.map(SdpWriterInputs::keyword).orElse("-"),
                        "a=extmap:" + id + direction.map(value -> "/" + keyword(value)).orElse("") + " " + uri,
                        fields("id", "" + id, "direction", direction.map(SdpWriterInputs::keyword).orElse(""),
                                "uri", uri, "attributes", ""),
                        () -> new SdpAttribute.Extmap(id, direction, URI.create(uri), Optional.empty()));
            }
        }
        for (var uri : List.of("http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
                "urn:ietf:params:rtp-hdrext:ssrc-audio-level", "urn:3gpp:video-orientation",
                "https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension")) {
            for (var attributes : List.of(Optional.<String>empty(), Optional.of("vad=on"), Optional.of("a b"))) {
                add(inputs, "extmap uri=" + uri + " attributes=" + attributes.orElse("-"),
                        "a=extmap:3 " + uri + attributes.map(value -> " " + value).orElse(""),
                        fields("id", "3", "direction", "", "uri", uri, "attributes", attributes.orElse("")),
                        () -> new SdpAttribute.Extmap(3, Optional.empty(), URI.create(uri), attributes));
            }
        }
        for (var ssrc : List.of(-1L, 0L, 1L, 4294967295L, 4294967296L)) {
            for (var value : List.of(Optional.<String>empty(), Optional.of("4TOk42mSjXCkVIa6"),
                    Optional.of("stream track"))) {
                add(inputs, "ssrc " + ssrc + " cname=" + value.orElse("-"),
                        "a=ssrc:" + ssrc + " cname" + value.map(text -> ":" + text).orElse(""),
                        fields("ssrc", "" + ssrc, "attribute", "cname", "value", value.orElse("")),
                        () -> new SdpAttribute.Ssrc(ssrc, "cname", value));
            }
        }
        for (var semantics : List.of("FID", "SIM", "FEC-FR", "a b")) {
            for (var ssrcs : List.of(List.<Long>of(), List.of(1L, 2L), List.of(0L))) {
                var joined = ssrcs.stream().map(String::valueOf).collect(Collectors.joining(" "));
                add(inputs, "ssrc-group " + semantics + " " + ssrcs,
                        "a=ssrc-group:" + semantics + (joined.isEmpty() ? "" : " " + joined),
                        fields("semantics", semantics, "ssrcs", joined),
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
                        "a=msid:" + stream + track.map(value -> " " + value).orElse(""),
                        fields("stream", stream, "track", track.orElse("")),
                        () -> new SdpAttribute.Msid(stream, track));
            }
        }
        for (var mid : List.of("0", "audio", repeat("m", 16), repeat("m", 17), "a b", "", "\u00e9")) {
            add(inputs, "mid length=" + mid.length() + " '" + mid + "'", "a=mid:" + mid, fields("id", mid),
                    () -> new SdpAttribute.Mid(mid));
        }
        for (var mids : List.of(List.<String>of(), List.of("0"), List.of("0", "1", "2"))) {
            add(inputs, "group BUNDLE " + mids, "a=group:BUNDLE" + mids.stream().map(mid -> " " + mid)
                            .collect(Collectors.joining()), fields("semantics", "BUNDLE", "mids", String.join(" ", mids)),
                    () -> new SdpAttribute.Group("BUNDLE", mids));
        }
        for (var id : List.of("q", "h1", "a-b", "a_b", repeat("r", 255), repeat("r", 256), "")) {
            for (var direction : SdpAttribute.Rid.Direction.values()) {
                var keyword = direction == SdpAttribute.Rid.Direction.SEND ? "send" : "recv";
                add(inputs, "rid id=" + id.length() + ":" + (id.isEmpty() ? "" : id.substring(0, Math.min(3, id.length())))
                                + " " + keyword, "a=rid:" + id + " " + keyword,
                        fields("id", id, "direction", keyword, "pts", "", "restrictions", ""),
                        () -> new SdpAttribute.Rid(id, direction, List.of(), Map.of()));
            }
        }
        var restrictions = new LinkedHashMap<String, String>();
        restrictions.put("max-width", "1280");
        restrictions.put("max-fps", "");
        for (var pts : List.of(List.<Integer>of(), List.of(96), List.of(96, 97))) {
            for (var restriction : List.of(Map.<String, String>of(), Map.copyOf(Map.of("max-br", "64000")),
                    restrictions)) {
                // RFC 8851 section 10: the formats are "pt=" and a list, then the restrictions, each after a ";"
                var formats = pts.stream().map(String::valueOf).collect(Collectors.joining(","));
                var params = restriction.entrySet().stream()
                        .map(entry -> entry.getValue().isEmpty() ? entry.getKey() : entry.getKey() + "="
                                + entry.getValue()).toList();
                var parts = new ArrayList<String>();
                if (!pts.isEmpty()) {
                    parts.add("pt=" + formats);
                }
                parts.addAll(params);
                add(inputs, "rid pts=" + pts + " restrictions=" + restriction,
                        "a=rid:q send" + (parts.isEmpty() ? "" : " " + String.join(";", parts)),
                        fields("id", "q", "direction", "send", "pts", formats, "restrictions",
                                restriction.entrySet().stream().map(entry -> entry.getKey() + "=" + entry.getValue())
                                        .collect(Collectors.joining(";"))),
                        () -> new SdpAttribute.Rid("q", SdpAttribute.Rid.Direction.SEND, pts, restriction));
            }
        }
        for (var rids : List.of(List.of("q"), List.of("q", "h", "f"), List.of("a-b"), List.of("1"))) {
            add(inputs, "simulcast sending " + rids, "a=simulcast:send " + String.join(";", rids),
                    fields("send", String.join(";", rids), "receive", ""), () -> SdpAttribute.Simulcast.sending(rids));
        }
        var paused = List.of(List.of(new SdpAttribute.Simulcast.Stream("q", true),
                new SdpAttribute.Simulcast.Stream("h", false)));
        add(inputs, "simulcast paused alternative", "a=simulcast:send ~q,h", fields("send", "~q,h", "receive", ""),
                () -> new SdpAttribute.Simulcast(paused, List.of()));
        add(inputs, "simulcast receive", "a=simulcast:recv r1", fields("send", "", "receive", "r1"),
                () -> new SdpAttribute.Simulcast(List.of(),
                        List.of(List.of(new SdpAttribute.Simulcast.Stream("r1", false)))));
        var ufrags = List.of("abc", "abcd", "a+/b", repeat("u", 256), repeat("u", 257), "ab-c", "");
        for (var i = 0; i < ufrags.size(); i++) {
            var ufrag = ufrags.get(i);
            add(inputs, "ice-ufrag #" + i + " length=" + ufrag.length(), "a=ice-ufrag:" + ufrag,
                    fields("ufrag", ufrag), () -> new SdpAttribute.IceUfrag(ufrag));
        }
        var passwords = List.of(repeat("p", 21), repeat("p", 22), repeat("p", 256), repeat("p", 257),
                repeat("p", 21) + "-");
        for (var i = 0; i < passwords.size(); i++) {
            var password = passwords.get(i);
            add(inputs, "ice-pwd #" + i + " length=" + password.length(), "a=ice-pwd:" + password,
                    fields("password", password), () -> new SdpAttribute.IcePwd(password));
        }
        for (var options : List.of(List.<String>of(), List.of("trickle"), List.of("trickle", "ice2"),
                List.of("renomination"), List.of("a-b"))) {
            add(inputs, "ice-options " + options, "a=ice-options:" + String.join(" ", options),
                    fields("options", String.join(" ", options)), () -> new SdpAttribute.IceOptions(options));
        }
        for (var length : List.of(1, 20, 32, 48, 64)) {
            for (var hash : List.of("sha-1", "sha-256", "SHA-256", "sha-512", "md5")) {
                var digest = HexFormat.ofDelimiter(":").withUpperCase().formatHex(new byte[length]);
                add(inputs, "fingerprint " + hash + " of " + length + " bytes", "a=fingerprint:" + hash + " " + digest,
                        fields("hash", hash.toLowerCase(Locale.ROOT), "fingerprint", digest),
                        () -> SdpAttribute.Fingerprint.of(hash, new byte[length]));
            }
        }
        add(inputs, "fingerprint lowercase text", "a=fingerprint:sha-256 ab:cd:ef",
                fields("hash", "sha-256", "fingerprint", "AB:CD:EF"),
                () -> new SdpAttribute.Fingerprint("sha-256", "ab:cd:ef"));
        for (var role : SetupRole.values()) {
            var keyword = switch (role) {
                case ACTIVE -> "active";
                case PASSIVE -> "passive";
                case ACTPASS -> "actpass";
                case HOLDCONN -> "holdconn";
            };
            add(inputs, "setup " + role, "a=setup:" + keyword, fields("role", keyword),
                    () -> new SdpAttribute.Setup(role));
        }
        var ids = List.of(repeat("t", 19), repeat("t", 20), repeat("t", 255), repeat("t", 256),
                "abc+/-_" + repeat("x", 13), repeat("t", 19) + ".");
        for (var i = 0; i < ids.size(); i++) {
            var id = ids.get(i);
            add(inputs, "tls-id #" + i + " length=" + id.length(), "a=tls-id:" + id, fields("id", id),
                    () -> new SdpAttribute.TlsId(id));
        }
        for (var port : List.of(-1, 0, 9, 65535, 65536)) {
            for (var connection : List.of(Optional.<String>empty(), Optional.of("IN IP4 0.0.0.0"),
                    Optional.of("IN IP6 ::"))) {
                add(inputs, "rtcp " + port + " " + connection.orElse("-"),
                        "a=rtcp:" + port + connection.map(value -> " " + value).orElse(""),
                        fields("port", "" + port, "connection", connection.orElse("")),
                        () -> new SdpAttribute.Rtcp(port, connection));
            }
            add(inputs, "sctp-port " + port, "a=sctp-port:" + port, fields("port", "" + port),
                    () -> new SdpAttribute.SctpPort(port));
        }
        for (var size : List.of(-1L, 0L, 65536L, 262144L, Long.MAX_VALUE)) {
            add(inputs, "max-message-size " + size, "a=max-message-size:" + size, fields("size", "" + size),
                    () -> new SdpAttribute.MaxMessageSize(size));
        }
        for (var suite : SrtpCryptoSuite.values()) {
            // the key material of a valid key for the suite; each tag then builds its record around it
            var keySalt = SdesCrypto.generate(1, suite).keySalt();
            for (var tag : List.of(-1, 0, 1, 999999999, 1000000000)) {
                add(inputs, "crypto " + suite + " tag=" + tag,
                        "a=crypto:" + tag + " " + suite.name() + " inline:" + Base64.getEncoder().encodeToString(keySalt),
                        fields("tag", "" + tag, "suite", suite.name(), "keys", "1", "method", "inline", "key",
                                HexFormat.of().formatHex(keySalt), "lifetime", "", "mki", "", "parameters", ""),
                        () -> new SdpAttribute.Crypto(new SdesCrypto(tag, suite, keySalt)));
            }
        }
        for (var milliseconds : List.of(-1, 0, 1, 20, 120)) {
            add(inputs, "ptime " + milliseconds, "a=ptime:" + milliseconds, fields("milliseconds", "" + milliseconds),
                    () -> new SdpAttribute.Ptime(milliseconds));
            add(inputs, "maxptime " + milliseconds, "a=maxptime:" + milliseconds,
                    fields("milliseconds", "" + milliseconds), () -> new SdpAttribute.MaxPtime(milliseconds));
        }
        for (var pacing : List.of(-1L, 0L, 50L, 9999999999L, 10000000000L)) {
            add(inputs, "ice-pacing " + pacing, "a=ice-pacing:" + pacing, fields("milliseconds", "" + pacing),
                    () -> new SdpAttribute.IcePacing(pacing));
        }
        for (var address : List.of("192.0.2.1", "2001:db8::1", "host.example")) {
            for (var component : List.of(0, 1, 256, 257)) {
                add(inputs, "remote-candidates " + component + " " + address,
                        "a=remote-candidates:" + component + " " + address + " 9",
                        fields("candidates", component + " " + address + " 9"),
                        () -> new SdpAttribute.RemoteCandidates(List.of(
                                new SdpAttribute.RemoteCandidates.RemoteCandidate(component, address, 9))));
            }
        }
        for (var direction : MediaDirection.values()) {
            add(inputs, "direction " + direction, "a=" + keyword(direction), fields("name", keyword(direction)),
                    () -> new SdpAttribute.Direction(direction));
        }
        flag(inputs, "extmap-allow-mixed", SdpAttribute.ExtmapAllowMixed::new);
        flag(inputs, "ice-lite", SdpAttribute.IceLite::new);
        flag(inputs, "end-of-candidates", SdpAttribute.EndOfCandidates::new);
        flag(inputs, "rtcp-mux", SdpAttribute.RtcpMux::new);
        flag(inputs, "rtcp-mux-only", SdpAttribute.RtcpMuxOnly::new);
        flag(inputs, "rtcp-rsize", SdpAttribute.RtcpRsize::new);
        flag(inputs, "cryptex", SdpAttribute.Cryptex::new);
        flag(inputs, "bundle-only", SdpAttribute.BundleOnly::new);
    }

    private static void flag(List<Input> inputs, String name, Supplier<SdpAttribute> attribute) {
        add(inputs, name, "a=" + name, fields("name", name), attribute);
    }

    /// {@return the RFC 8839 section 5.1 keyword of a candidate type, by the meaning its constant documents}
    private static String keyword(IceCandidateType type) {
        return switch (type) {
            case HOST -> "host";
            case SERVER_REFLEXIVE -> "srflx";
            case PEER_REFLEXIVE -> "prflx";
            case RELAY -> "relay";
        };
    }

    /// {@return the RFC 6544 section 4.5 keyword of a TCP candidate type}
    private static String keyword(IceTcpType type) {
        return switch (type) {
            case ACTIVE -> "active";
            case PASSIVE -> "passive";
            case SO -> "so";
        };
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
            inputs.add(new Input("candidate foundation length=" + foundation.length(),
                    "a=candidate:" + foundation + " 1 udp 2122260223 192.0.2.10 50000 typ host",
                    candidate(foundation, "1", "udp", "2122260223", "192.0.2.10", "50000", "host", "", "", "", ""),
                    () -> new IceCandidate(foundation, 1, IceProtocol.UDP, 2122260223L, "192.0.2.10", 50000,
                            IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(),
                            Optional.empty()).toSdp()));
        }
        for (var component : List.of(1, 2, 256)) {
            for (var priority : List.of(0L, 1L, 2147483647L, 2147483648L, 4294967295L)) {
                inputs.add(new Input("candidate component=" + component + " priority=" + priority,
                        "a=candidate:1 " + component + " udp " + priority + " 192.0.2.10 50000 typ host",
                        candidate("1", "" + component, "udp", "" + priority, "192.0.2.10", "50000", "host", "", "",
                                "", ""),
                        () -> new IceCandidate("1", component, IceProtocol.UDP, priority, "192.0.2.10", 50000,
                                IceCandidateType.HOST, Optional.empty(), Optional.empty(), Optional.empty(),
                                Optional.empty()).toSdp()));
            }
        }
    }

    private static Map<String, String> candidate(String foundation, String component, String transport,
                                                 String priority, String address, String port, String type,
                                                 String raddr, String rport, String tcptype, String ufrag) {
        return fields("foundation", foundation, "component", component, "transport", transport, "priority", priority,
                "address", address, "port", port, "type", type, "raddr", raddr, "rport", rport, "tcptype", tcptype,
                "ufrag", ufrag);
    }

    private static void candidateInputs(List<Input> inputs, List<String> addresses, IceCandidateType type,
                                        IceProtocol protocol, Optional<IceTcpType> tcpType) {
        for (var address : addresses) {
            // an mDNS name stands only for a host candidate's own address
            if (address.endsWith(".local") && type != IceCandidateType.HOST) {
                continue;
            }
            for (var ufrag : List.of(Optional.<String>empty(), Optional.of("ZpRX"))) {
                // RFC 8839 section 5.1: a reflexive or relayed candidate carries raddr and rport, a host one neither;
                // the related port differs from the candidate's own, so a writer that confuses them is seen
                var relatedHost = address.contains(":") ? "2001:db8::20" : "198.51.100.20";
                Optional<InetSocketAddress> related = type == IceCandidateType.HOST ? Optional.empty()
                        : Optional.of(new InetSocketAddress(InetAddress.ofLiteral(relatedHost), 40000));
                // RFC 6544 section 4.5: an active TCP candidate's port is 9
                var port = tcpType.filter(value -> value == IceTcpType.ACTIVE).isPresent() ? 9 : 50000;
                var transport = protocol == IceProtocol.TCP ? "tcp" : "udp";
                var intended = "a=candidate:4 1 " + transport + " 1677729535 " + address + " " + port + " typ "
                        + keyword(type) + related.map(value -> " raddr " + relatedHost + " rport 40000").orElse("")
                        + tcpType.map(value -> " tcptype " + keyword(value)).orElse("")
                        + ufrag.map(value -> " ufrag " + value).orElse("");
                inputs.add(new Input("candidate " + keyword(type) + " " + transport
                        + tcpType.map(value -> " " + keyword(value)).orElse("") + " " + address
                        + ufrag.map(value -> " ufrag").orElse(""), intended,
                        candidate("4", "1", transport, "1677729535", address, "" + port, keyword(type),
                                related.isPresent() ? relatedHost : "", related.isPresent() ? "40000" : "",
                                tcpType.map(SdpWriterInputs::keyword).orElse(""), ufrag.orElse("")),
                        () -> new IceCandidate("4", 1, protocol, 1677729535L, address, port, type, tcpType, related,
                                ufrag, Optional.empty()).toSdp()));
            }
        }
    }
}
