package com.github.auties00.parley.harness.wire;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/// The rules of data channels on the wire, from RFC 8831 and RFC 8832, over the `sctp.data` units of a capture of a
/// plaintext SCTP association: what every DATA chunk carrying DCEP or user data must look like, whatever the
/// application asked for.
///
/// | Rule | Holds | Source |
/// |---|---|---|
/// | `dcep.ordered` | every DCEP message (PPID 50) is sent ordered: the U bit is 0 | RFC 8832 section 6 |
/// | `dcep.deprecated-ppid` | no chunk carries PPID 52 or 54 | RFC 8831 section 8 |
/// | `dcep.empty-message` | a chunk of PPID 56 or 57 (an empty message) carries one byte | RFC 8831 section 6.6 |
/// | `dcep.stream-parity` | a `DATA_CHANNEL_OPEN` from the DTLS client is on an even stream, from the server on an odd one | RFC 8832 section 6 |
/// | `dcep.open-answered` | every `DATA_CHANNEL_OPEN` is answered by a `DATA_CHANNEL_ACK` from the other side on its stream | RFC 8832 section 6 |
/// | `dcep.open-first` | no user message on a stream precedes the opener's `DATA_CHANNEL_OPEN`, or the acceptor's `DATA_CHANNEL_ACK`, by TSN | RFC 8832 section 6 |
/// | `dcep.u-bit` | a user message sent before its sender received anything on the channel is ordered; after, it is unordered (U bit 1) exactly when the application created the channel unordered | RFC 8832 section 6, W3C `RTCDataChannelInit.ordered` |
///
/// For `dcep.u-bit` the opener has received something on a stream from the first frame the acceptor sent on it (its
/// ACK, or a user message), and the acceptor from the frame of the OPEN; a capture taken on a path that delivers at
/// once, inside the send, orders the frames as the receivers saw them.
public final class DcepRules {
    private static final Set<Long> USER_PPIDS = Set.of(51L, 53L, 56L, 57L);

    private DcepRules() {
        throw new AssertionError("DcepRules cannot be instantiated");
    }

    /// {@return the rules for an association between a DTLS client and server}
    ///
    /// @param client          the IP address of the DTLS client, as tshark writes `ip.src`
    /// @param server          the IP address of the DTLS server
    /// @param orderedByStream whether the application created each in-band channel ordered, by the stream its `id()`
    ///                        reports (which the caller's intents check against the stream of its OPEN)
    public static List<WireCheck.Rule> rules(String client, String server, Map<Long, Boolean> orderedByStream) {
        return List.of(
                rule("dcep.ordered", "RFC 8832 section 6", units -> {
                    var problems = new ArrayList<String>();
                    var dcep = data(units).stream().filter(unit -> ppid(unit) == 50).toList();
                    for (var unit : dcep) {
                        if (unit.number("sctp.data_u_bit") != 0) {
                            problems.add(unit + ": DCEP message sent unordered");
                        }
                    }
                    return new WireCheck.Verdict(dcep.size(), problems);
                }),
                rule("dcep.deprecated-ppid", "RFC 8831 section 8", units -> {
                    var problems = new ArrayList<String>();
                    var all = data(units);
                    for (var unit : all) {
                        if (ppid(unit) == 52 || ppid(unit) == 54) {
                            problems.add(unit + ": PPID " + ppid(unit));
                        }
                    }
                    return new WireCheck.Verdict(all.size(), problems);
                }),
                rule("dcep.empty-message", "RFC 8831 section 6.6", units -> {
                    var problems = new ArrayList<String>();
                    var empty = data(units).stream().filter(unit -> ppid(unit) == 56 || ppid(unit) == 57).toList();
                    for (var unit : empty) {
                        var length = unit.first("data.len").map(Long::parseLong).orElse(-1L);
                        if (length != 1) {
                            problems.add(unit + ": empty message of PPID " + ppid(unit) + " carries " + length
                                    + " bytes");
                        }
                    }
                    return new WireCheck.Verdict(empty.size(), problems);
                }),
                rule("dcep.stream-parity", "RFC 8832 section 6", units -> {
                    var problems = new ArrayList<String>();
                    var opens = messages(units, 3);
                    for (var unit : opens) {
                        var sid = unit.number("sctp.data_sid");
                        var from = unit.first("ip.src").orElse("");
                        if (from.equals(client) && sid % 2 != 0 || from.equals(server) && sid % 2 != 1) {
                            problems.add(unit + ": DATA_CHANNEL_OPEN from the DTLS "
                                    + (from.equals(client) ? "client" : "server") + " on stream " + sid);
                        }
                    }
                    return new WireCheck.Verdict(opens.size(), problems);
                }),
                rule("dcep.open-answered", "RFC 8832 section 6", units -> {
                    var problems = new ArrayList<String>();
                    var opens = messages(units, 3);
                    var acks = messages(units, 2);
                    for (var open : opens) {
                        var sid = open.number("sctp.data_sid");
                        var from = open.first("ip.src").orElse("");
                        var answered = acks.stream().anyMatch(ack -> ack.number("sctp.data_sid") == sid
                                && !ack.first("ip.src").orElse("").equals(from)
                                && ack.number("frame.number") > open.number("frame.number"));
                        if (!answered) {
                            problems.add(open + ": DATA_CHANNEL_OPEN on stream " + sid + " never acknowledged");
                        }
                    }
                    return new WireCheck.Verdict(opens.size(), problems);
                }),
                rule("dcep.open-first", "RFC 8832 section 6", units -> {
                    var problems = new ArrayList<String>();
                    var first = firstDcep(units);
                    var user = user(units);
                    var judged = 0;
                    for (var unit : user) {
                        var key = unit.first("ip.src").orElse("") + "/" + unit.number("sctp.data_sid");
                        var dcep = first.get(key);
                        if (dcep == null) {
                            continue;
                        }
                        judged++;
                        if (unit.number("sctp.data_tsn_raw") < dcep.number("sctp.data_tsn_raw")) {
                            problems.add(unit + ": user message of TSN " + unit.number("sctp.data_tsn_raw")
                                    + " before the sender's DCEP message of TSN " + dcep.number("sctp.data_tsn_raw"));
                        }
                    }
                    return new WireCheck.Verdict(judged, problems);
                }),
                rule("dcep.u-bit", "RFC 8832 section 6, W3C RTCDataChannelInit.ordered", units -> {
                    var problems = new ArrayList<String>();
                    var ordered = new HashMap<Long, Boolean>();
                    // the frame from which a sender has received something on a stream, by sender/stream
                    var heardFrom = new HashMap<String, Long>();
                    var all = data(units);
                    for (var open : messages(units, 3)) {
                        var sid = open.number("sctp.data_sid");
                        var wanted = orderedByStream.get(sid);
                        if (wanted == null) {
                            continue;
                        }
                        ordered.put(sid, wanted);
                        var opener = open.first("ip.src").orElse("");
                        for (var unit : all) {
                            var from = unit.first("ip.src").orElse("");
                            if (unit.number("sctp.data_sid") == sid && !from.equals(opener)) {
                                heardFrom.putIfAbsent(opener + "/" + sid, unit.number("frame.number"));
                                heardFrom.putIfAbsent(from + "/" + sid, open.number("frame.number"));
                            }
                        }
                    }
                    var judged = 0;
                    for (var unit : user(units)) {
                        var sid = unit.number("sctp.data_sid");
                        var wanted = ordered.get(sid);
                        if (wanted == null) {
                            continue;
                        }
                        judged++;
                        var since = heardFrom.get(unit.first("ip.src").orElse("") + "/" + sid);
                        var unordered = unit.number("sctp.data_u_bit") == 1;
                        if (since == null || unit.number("frame.number") < since) {
                            if (unordered) {
                                problems.add(unit + ": a user message on stream " + sid + " sent unordered before "
                                        + "its sender received anything on the channel");
                            }
                        } else if (unordered == wanted) {
                            problems.add(unit + ": a user message on the " + (wanted ? "ordered" : "unordered")
                                    + " channel of stream " + sid + " has the U bit " + (unordered ? 1 : 0));
                        }
                    }
                    return new WireCheck.Verdict(judged, problems);
                }));
    }

    private static WireCheck.Rule rule(String id, String source,
                                       java.util.function.Function<List<WireDecode.Unit>, WireCheck.Verdict> body) {
        return new WireCheck.Rule() {
            @Override
            public String id() {
                return id;
            }

            @Override
            public String source() {
                return source;
            }

            @Override
            public WireCheck.Verdict check(List<WireDecode.Unit> units) {
                return body.apply(units);
            }
        };
    }

    /// {@return the distinct DATA chunks, one per sender and TSN}
    static List<WireDecode.Unit> data(List<WireDecode.Unit> units) {
        var byKey = new java.util.LinkedHashMap<String, WireDecode.Unit>();
        for (var unit : units) {
            if (unit.kind().equals("sctp.data")) {
                byKey.putIfAbsent(WireDecode.key(unit), unit);
            }
        }
        return List.copyOf(byKey.values());
    }

    private static long ppid(WireDecode.Unit unit) {
        return unit.number("sctp.data_payload_proto_id");
    }

    private static List<WireDecode.Unit> messages(List<WireDecode.Unit> units, int type) {
        return data(units).stream().filter(unit -> ppid(unit) == 50 && unit.first("rtcdc.message_type")
                .map(value -> WireDecode.number(value).orElse(-1L) == type).orElse(false)).toList();
    }

    private static List<WireDecode.Unit> user(List<WireDecode.Unit> units) {
        return data(units).stream().filter(unit -> USER_PPIDS.contains(ppid(unit))).toList();
    }

    /// {@return the first DCEP message each sender sent on each stream, by `sender/stream`}
    private static Map<String, WireDecode.Unit> firstDcep(List<WireDecode.Unit> units) {
        var first = new HashMap<String, WireDecode.Unit>();
        for (var unit : data(units)) {
            if (ppid(unit) == 50) {
                first.putIfAbsent(unit.first("ip.src").orElse("") + "/" + unit.number("sctp.data_sid"), unit);
            }
        }
        return first;
    }
}
