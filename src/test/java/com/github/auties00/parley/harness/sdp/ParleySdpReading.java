package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.sdp.Bandwidth;
import com.github.auties00.parley.sdp.Origin;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.sdp.SdpLine;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

/// Parley's reading of a line, in the fields [SecondSdpReader] writes: the subject of the differential, never its
/// judge. Each typed record of `SdpAttribute`, `IceCandidate.parse`, `Origin.tryParse` and `Bandwidth.tryParse`
/// becomes the same named fields, with numbers in decimal and the case rules of the second reader.
final class ParleySdpReading {
    private ParleySdpReading() {
    }

    /// What Parley made of a line.
    sealed interface Reading {
        /// A typed reading.
        record Typed(Map<String, String> fields) implements Reading {
        }

        /// Parley refused the line: an `Invalid` record, or an exception of the parser.
        record Refused(String why) implements Reading {
        }

        /// Parley keeps the line as text it does not read (`Other`).
        record Untyped() implements Reading {
        }
    }

    /// {@return Parley's reading of an `a=` line on its own, through `SdpAttribute.parse`}
    static Reading attribute(String line) {
        SdpAttribute attribute;
        try {
            attribute = SdpAttribute.parse(new SdpLine('a', line.substring(2)));
        } catch (IllegalArgumentException exception) {
            return new Reading.Refused("SdpAttribute.parse threw " + exception.getMessage());
        }
        return attribute(attribute);
    }

    /// {@return the reading of a typed attribute record, as a parsed description or `SdpAttribute.parse` holds it}
    ///
    /// The keywords of an enum (a direction, a setup role, a candidate type) are the RFC's keyword for the meaning the
    /// constant documents, written here from the constant itself rather than through the enum's own SDP name, so an
    /// enum whose reading and writing agree with each other but not with the RFC is still seen.
    static Reading attribute(SdpAttribute attribute) {
        var fields = new LinkedHashMap<String, String>();
        switch (attribute) {
            case SdpAttribute.Invalid invalid -> {
                return new Reading.Refused("Invalid: " + invalid.reason());
            }
            case SdpAttribute.Other _ -> {
                return new Reading.Untyped();
            }
            case SdpAttribute.Rtpmap rtpmap -> {
                fields.put("pt", Integer.toString(rtpmap.payloadType()));
                fields.put("encoding", rtpmap.encodingName());
                fields.put("clock", Integer.toString(rtpmap.clockRate()));
                fields.put("channels", rtpmap.channels().isPresent() ? Integer.toString(rtpmap.channels().getAsInt())
                        : "");
            }
            case SdpAttribute.Fmtp fmtp -> {
                fields.put("pt", Integer.toString(fmtp.payloadType()));
                fields.put("parameters", fmtp.parameters());
            }
            case SdpAttribute.RtcpFb feedback -> {
                fields.put("pt", feedback.payloadType().isPresent()
                        ? Integer.toString(feedback.payloadType().getAsInt()) : "*");
                fields.put("type", feedback.type());
                fields.put("parameter", feedback.parameter().orElse(""));
            }
            case SdpAttribute.Extmap extmap -> {
                fields.put("id", Integer.toString(extmap.id()));
                fields.put("direction", extmap.direction().map(ParleySdpReading::keyword).orElse(""));
                fields.put("uri", extmap.uri().toString());
                fields.put("attributes", extmap.attributes().orElse(""));
            }
            case SdpAttribute.Ssrc ssrc -> {
                fields.put("ssrc", Long.toString(ssrc.ssrc()));
                fields.put("attribute", ssrc.attribute());
                fields.put("value", ssrc.value().orElse(""));
            }
            case SdpAttribute.SsrcGroup group -> {
                fields.put("semantics", group.semantics());
                fields.put("ssrcs", group.ssrcs().stream().map(String::valueOf).collect(Collectors.joining(" ")));
            }
            case SdpAttribute.Msid msid -> {
                fields.put("stream", msid.streamId());
                fields.put("track", msid.trackId().orElse(""));
            }
            case SdpAttribute.Mid mid -> fields.put("id", mid.id());
            case SdpAttribute.Group group -> {
                fields.put("semantics", group.semantics());
                fields.put("mids", String.join(" ", group.mids()));
            }
            case SdpAttribute.Rid rid -> {
                fields.put("id", rid.id());
                fields.put("direction", switch (rid.direction()) {
                    case SEND -> "send";
                    case RECV -> "recv";
                });
                fields.put("pts", rid.payloadTypes().stream().map(String::valueOf).collect(Collectors.joining(",")));
                fields.put("restrictions", rid.restrictions().entrySet().stream()
                        .map(entry -> entry.getKey() + "=" + entry.getValue()).collect(Collectors.joining(";")));
            }
            case SdpAttribute.Simulcast simulcast -> {
                fields.put("send", streams(simulcast.send()));
                fields.put("receive", streams(simulcast.receive()));
            }
            case SdpAttribute.IceUfrag ufrag -> fields.put("ufrag", ufrag.ufrag());
            case SdpAttribute.IcePwd password -> fields.put("password", password.password());
            case SdpAttribute.IceOptions options -> fields.put("options", String.join(" ", options.options()));
            case SdpAttribute.IcePacing pacing -> fields.put("milliseconds", Long.toString(pacing.milliseconds()));
            case SdpAttribute.Candidate candidate -> {
                try {
                    fields.putAll(candidate(candidate.value()));
                } catch (IllegalArgumentException exception) {
                    return new Reading.Refused("IceCandidate.parse threw " + exception.getMessage());
                }
            }
            case SdpAttribute.RemoteCandidates remote -> fields.put("candidates", remote.candidates().stream()
                    .map(candidate -> candidate.component() + " " + candidate.address() + " " + candidate.port())
                    .collect(Collectors.joining(",")));
            case SdpAttribute.Fingerprint fingerprint -> {
                fields.put("hash", fingerprint.hashFunction().toLowerCase(Locale.ROOT));
                fields.put("fingerprint", fingerprint.fingerprint().toUpperCase(Locale.ROOT));
            }
            case SdpAttribute.Setup setup -> fields.put("role", switch (setup.role()) {
                case ACTIVE -> "active";
                case PASSIVE -> "passive";
                case ACTPASS -> "actpass";
                case HOLDCONN -> "holdconn";
            });
            case SdpAttribute.TlsId id -> fields.put("id", id.id());
            case SdpAttribute.Rtcp rtcp -> {
                fields.put("port", Integer.toString(rtcp.port()));
                fields.put("connection", rtcp.connection().orElse(""));
            }
            case SdpAttribute.SctpPort port -> fields.put("port", Integer.toString(port.port()));
            case SdpAttribute.MaxMessageSize size -> fields.put("size", Long.toString(size.size()));
            case SdpAttribute.Crypto crypto -> {
                var sdes = crypto.crypto();
                fields.put("tag", Integer.toString(sdes.tag()));
                fields.put("suite", sdes.suite().name());
                fields.put("keys", "1");
                fields.put("method", "inline");
                fields.put("key", HexFormat.of().formatHex(sdes.keySalt()));
                fields.put("lifetime", sdes.lifetime().isPresent() ? Long.toString(sdes.lifetime().getAsLong()) : "");
                fields.put("mki", sdes.mki().map(mki -> mki.value() + ":" + mki.length()).orElse(""));
                fields.put("parameters", String.join(" ", sdes.sessionParameters()));
            }
            case SdpAttribute.Ptime ptime -> fields.put("milliseconds", Integer.toString(ptime.milliseconds()));
            case SdpAttribute.MaxPtime ptime -> fields.put("milliseconds", Integer.toString(ptime.milliseconds()));
            case SdpAttribute.ExtmapAllowMixed _ -> fields.put("name", "extmap-allow-mixed");
            case SdpAttribute.IceLite _ -> fields.put("name", "ice-lite");
            case SdpAttribute.EndOfCandidates _ -> fields.put("name", "end-of-candidates");
            case SdpAttribute.RtcpMux _ -> fields.put("name", "rtcp-mux");
            case SdpAttribute.RtcpMuxOnly _ -> fields.put("name", "rtcp-mux-only");
            case SdpAttribute.RtcpRsize _ -> fields.put("name", "rtcp-rsize");
            case SdpAttribute.Cryptex _ -> fields.put("name", "cryptex");
            case SdpAttribute.BundleOnly _ -> fields.put("name", "bundle-only");
            case SdpAttribute.Direction direction -> fields.put("name", keyword(direction.direction()));
        }
        return new Reading.Typed(fields);
    }

    /// {@return the fields of a candidate as `IceCandidate.parse` reads it}
    ///
    /// @throws IllegalArgumentException as `IceCandidate.parse` does
    static Map<String, String> candidate(String value) {
        var candidate = IceCandidate.parse(value);
        var fields = new LinkedHashMap<String, String>();
        fields.put("foundation", candidate.foundation());
        fields.put("component", Integer.toString(candidate.component()));
        fields.put("transport", switch (candidate.protocol()) {
            case UDP -> "udp";
            case TCP -> "tcp";
            case TLS -> "tls";
        });
        fields.put("priority", Long.toString(candidate.priority()));
        fields.put("address", candidate.address());
        fields.put("port", Integer.toString(candidate.port()));
        fields.put("type", switch (candidate.type()) {
            case HOST -> "host";
            case SERVER_REFLEXIVE -> "srflx";
            case PEER_REFLEXIVE -> "prflx";
            case RELAY -> "relay";
        });
        fields.put("raddr", candidate.relatedAddress().map(ParleySdpReading::host).orElse(""));
        fields.put("rport", candidate.relatedAddress().map(address -> Integer.toString(address.getPort()))
                .orElse(""));
        fields.put("tcptype", candidate.tcpType().map(type -> switch (type) {
            case ACTIVE -> "active";
            case PASSIVE -> "passive";
            case SO -> "so";
        }).orElse(""));
        fields.put("ufrag", candidate.usernameFragment().orElse(""));
        return fields;
    }

    /// {@return the reading of the origin a parsed description holds, in the fields of an `o=` line}
    static Reading origin(java.util.Optional<Origin> origin) {
        if (origin.isEmpty()) {
            return new Reading.Refused("the description holds no origin");
        }
        var fields = new LinkedHashMap<String, String>();
        fields.put("username", origin.get().username());
        fields.put("sessionId", origin.get().sessionId());
        fields.put("sessionVersion", origin.get().sessionVersion());
        fields.put("networkType", origin.get().networkType());
        fields.put("addressType", origin.get().addressType());
        fields.put("address", origin.get().address());
        return new Reading.Typed(fields);
    }

    /// {@return Parley's reading of an `o=`, `b=`, `c=` or `m=` line, or a typed reading without fields for another}
    ///
    /// @param line     the line
    /// @param sections the media sections Parley parsed the description into, for an `m=` line
    /// @param section  the index of the section an `m=` line starts
    static Reading field(String line, List<com.github.auties00.parley.sdp.MediaDescription> sections, int section) {
        var fields = new LinkedHashMap<String, String>();
        var value = line.substring(2);
        switch (line.charAt(0)) {
            case 'o' -> {
                var origin = Origin.tryParse(value);
                if (origin.isEmpty()) {
                    return new Reading.Refused("Origin.tryParse found nothing");
                }
                fields.put("username", origin.get().username());
                fields.put("sessionId", origin.get().sessionId());
                fields.put("sessionVersion", origin.get().sessionVersion());
                fields.put("networkType", origin.get().networkType());
                fields.put("addressType", origin.get().addressType());
                fields.put("address", origin.get().address());
            }
            case 'b' -> {
                var bandwidth = Bandwidth.tryParse(value);
                if (bandwidth.isEmpty()) {
                    return new Reading.Refused("Bandwidth.tryParse found nothing");
                }
                fields.put("type", bandwidth.get().type());
                fields.put("value", Long.toString(bandwidth.get().value()));
            }
            case 'm' -> {
                var media = sections.get(section);
                fields.put("media", media.media());
                fields.put("port", Integer.toString(media.port()));
                fields.put("protocol", media.protocol());
                fields.put("formats", String.join(" ", media.formats()));
            }
            default -> {
            }
        }
        return new Reading.Typed(fields);
    }

    /// {@return the RFC 8866 section 6.7 keyword of a direction}
    static String keyword(com.github.auties00.parley.sdp.MediaDirection direction) {
        return switch (direction) {
            case SENDRECV -> "sendrecv";
            case SENDONLY -> "sendonly";
            case RECVONLY -> "recvonly";
            case INACTIVE -> "inactive";
        };
    }

    private static String streams(List<List<SdpAttribute.Simulcast.Stream>> streams) {
        var result = new ArrayList<String>();
        for (var alternatives : streams) {
            result.add(alternatives.stream().map(stream -> (stream.paused() ? "~" : "") + stream.rid())
                    .collect(Collectors.joining(",")));
        }
        return String.join(";", result);
    }

    private static String host(InetSocketAddress address) {
        var host = address.isUnresolved() ? address.getHostString() : address.getAddress().getHostAddress();
        return host;
    }
}
