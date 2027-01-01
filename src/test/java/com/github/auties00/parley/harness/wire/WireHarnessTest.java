package com.github.auties00.parley.harness.wire;

import com.github.auties00.parley.fuzz.FuzzSeeds;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.harness.wire.WireCheck.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The wire tap checked on packets whose every field is known from the RFCs: the STUN messages of RFC 5769, typed in
/// from its text, and SCTP packets built byte by byte from the layouts of RFC 9260 and RFC 8832. Wrong intents and
/// broken packets are planted beside the right ones, and must come out as problems.
@DisplayName("wire tap harness")
class WireHarnessTest {
    /// RFC 5769 section 2.1: a request with `USERNAME` `evtj:h6vY`, `PRIORITY` `0x6e0001ff`, `ICE-CONTROLLED`.
    private static final byte[] REQUEST = FuzzSeeds.hex("""
            000100582112a442b7e7a701bc34d686fa87dfae802200105354554e207465737420636c69656e74
            002400046e0001ff80290008932ff9b151263b36000600096576746a3a6836765920202000080014
            9aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a280280004e57a3bcf""");

    /// RFC 5769 section 2.2: a response mapping `192.0.2.1` port `32853`.
    private static final byte[] RESPONSE = FuzzSeeds.hex("""
            0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f722000200008
            0001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96""");

    private static final InetSocketAddress CLIENT = new InetSocketAddress("192.0.2.1", 32853);
    private static final InetSocketAddress SERVER = new InetSocketAddress("192.0.2.2", 3478);

    private static Capture stunCapture(String name) throws Exception {
        var capture = Capture.open(Capture.directory(), name);
        capture.udp(CLIENT, SERVER, 1_000, REQUEST);
        capture.udp(SERVER, CLIENT, 2_000, RESPONSE);
        return capture;
    }

    private static List<Intent> rfc5769() {
        return List.of(
                Intent.one("request", "stun", map("stun.type", "0x0001", "ip.src", "192.0.2.1"),
                        map("stun.att.username", "evtj:h6vY", "stun.att.priority", "0x6e0001ff",
                                "stun.att.type", "has:0x8029", "stun.att.crc32.status", "1"),
                        "RFC 5769 section 2.1"),
                Intent.one("response", "stun", map("stun.type", "0x0101"),
                        map("stun.att.ipv4", "192.0.2.1", "stun.att.port", "32853", "stun.att.crc32.status", "1"),
                        "RFC 5769 section 2.2"));
    }

    @Test
    @DisplayName("reads the RFC 5769 messages as the RFC writes them")
    void stunVectors() throws Exception {
        var tshark = Tshark.require();
        var capture = stunCapture("harness-stun");
        for (var intent : rfc5769()) {
            capture.intend(intent);
        }
        capture.close();
        var report = WireCheck.check(capture, tshark, List.of(), Map.of(), List.of());
        report.assertClean();
        assertEquals(2, report.frames());
        assertEquals(7, report.comparisons());
    }

    @Test
    @DisplayName("reports a planted wrong value and an empty selection, and nothing else")
    void plantedIntents() throws Exception {
        var tshark = Tshark.require();
        var capture = stunCapture("harness-stun-planted");
        capture.intend(Intent.one("wrong username", "stun", map("stun.type", "0x0001"),
                map("stun.att.username", "evtj:h6vX"), "planted"));
        capture.intend(Intent.one("no such message", "stun", map("stun.type", "0x0111"), map(), "planted"));
        capture.close();
        var problems = WireCheck.check(capture, tshark, List.of(), Map.of(), List.of()).problems();
        assertEquals(2, problems.size(), String.valueOf(problems));
        assertTrue(problems.get(0).startsWith("wrong username: "), problems.get(0));
        assertTrue(problems.get(1).startsWith("no such message: selected 0"), problems.get(1));
    }

    @Test
    @DisplayName("reports a DCEP message whose label overruns it as a problem of the dissector")
    void malformed() throws Exception {
        var tshark = Tshark.require();
        var capture = Capture.open(Capture.directory(), "harness-dcep-malformed");
        var open = open(0x80, 256, 0, "chat", "");
        // the label length says 50 bytes; 4 follow (RFC 8832 section 5.1)
        open[8] = 0;
        open[9] = 50;
        capture.sctp(new InetSocketAddress("10.0.0.1", 5000), new InetSocketAddress("10.0.0.2", 5000), 1_000,
                sctp(data(false, 1, 0, 0, 50, open)));
        capture.close();
        var problems = WireCheck.check(capture, tshark, List.of(), Map.of(), List.of()).problems();
        assertTrue(problems.stream().anyMatch(problem -> problem.contains("malformed")), String.valueOf(problems));
    }

    /// An SCTP packet of RFC 9260 section 3 with the given DATA chunks; checksum zero, which tshark does not verify.
    private static byte[] sctp(byte[]... chunks) {
        var length = 12;
        for (var chunk : chunks) {
            length += chunk.length;
        }
        var packet = ByteBuffer.allocate(length).putShort((short) 5000).putShort((short) 5000).putInt(1).putInt(0);
        for (var chunk : chunks) {
            packet.put(chunk);
        }
        return packet.array();
    }

    /// A DATA chunk of RFC 9260 section 3.3.1, padded to four bytes: flags `U`, `B`, `E` as given.
    private static byte[] data(boolean unordered, long tsn, int sid, int ssn, int ppid, byte[] payload) {
        var length = 16 + payload.length;
        var chunk = ByteBuffer.allocate((length + 3) & ~3).put((byte) 0).put((byte) ((unordered ? 4 : 0) | 3))
                .putShort((short) length).putInt((int) tsn).putShort((short) sid).putShort((short) ssn).putInt(ppid)
                .put(payload);
        return chunk.array();
    }

    /// A `DATA_CHANNEL_OPEN` of RFC 8832 section 5.1.
    private static byte[] open(int channelType, int priority, int reliability, String label, String protocol) {
        var labelBytes = label.getBytes(StandardCharsets.UTF_8);
        var protocolBytes = protocol.getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(12 + labelBytes.length + protocolBytes.length).put((byte) 3)
                .put((byte) channelType).putShort((short) priority).putInt(reliability)
                .putShort((short) labelBytes.length).putShort((short) protocolBytes.length).put(labelBytes)
                .put(protocolBytes).array();
    }

    @Test
    @DisplayName("ties each SCTP payload to the chunk it came in, as RFC 8832 lays out DCEP")
    void dcepLayout() throws Exception {
        var tshark = Tshark.require();
        var capture = Capture.open(Capture.directory(), "harness-dcep");
        var from = new InetSocketAddress("10.0.0.1", 5000);
        var to = new InetSocketAddress("10.0.0.2", 5000);
        capture.sctp(from, to, 1_000, sctp(
                data(false, 100, 2, 0, 50, open(0x81, 512, 7, "game", "proto")),
                data(false, 101, 2, 1, 51, "hi".getBytes(StandardCharsets.US_ASCII)),
                data(true, 102, 4, 0, 57, new byte[]{0})));
        capture.intend(Intent.one("open", "sctp.data", map("rtcdc.label", "game"),
                map("sctp.data_tsn_raw", "100", "sctp.data_sid", "2", "sctp.data_payload_proto_id", "50",
                        "rtcdc.channel_type", "0x81", "rtcdc.priority", "512", "rtcdc.reliability_parameter", "7",
                        "rtcdc.protocol", "proto", "sctp.data_u_bit", "0"), "the packet as built"));
        capture.intend(Intent.one("text", "sctp.data", map("sctp.data_tsn_raw", "101"),
                map("data.data", WireCheck.hex("hi".getBytes(StandardCharsets.US_ASCII)), "rtcdc.label", "absent"),
                "the packet as built"));
        capture.intend(Intent.one("empty", "sctp.data", map("sctp.data_tsn_raw", "102"),
                map("data.len", "1", "sctp.data_u_bit", "1", "sctp.data_sid", "4"), "the packet as built"));
        capture.close();
        var report = WireCheck.check(capture, tshark, DcepRules.rules("10.0.0.1", "10.0.0.2", Map.of(2L, false)),
                Map.of(), List.of());
        // the open is never acknowledged, which is the one rule this packet breaks
        assertEquals(1, report.problems().size(), String.valueOf(report.problems()));
        assertTrue(report.problems().getFirst().startsWith("dcep.open-answered"), report.problems().getFirst());
    }

    @Test
    @DisplayName("with -x, keeps the same units and gives each field's bytes under @, a non-ASCII label's too")
    void fieldBytes() throws Exception {
        var tshark = Tshark.require();
        var capture = Capture.open(Capture.directory(), "harness-dcep-bytes");
        var from = new InetSocketAddress("10.0.0.1", 5000);
        var to = new InetSocketAddress("10.0.0.2", 5000);
        var label = "\u00fcn\u00efcode";
        capture.sctp(from, to, 1_000, sctp(
                data(false, 100, 2, 0, 50, open(0x81, 512, 7, label, "proto")),
                data(false, 101, 2, 1, 51, "hi".getBytes(StandardCharsets.US_ASCII))));
        var labelBytes = WireCheck.hex(label.getBytes(StandardCharsets.UTF_8));
        // the wrong encoding of the same text, which a dissector that reads the label by its bytes tells apart
        var latin1 = WireCheck.hex(label.getBytes(StandardCharsets.ISO_8859_1));
        capture.intend(Intent.one("open", "sctp.data", map("@rtcdc.label", labelBytes),
                map("sctp.data_tsn_raw", "100", "sctp.data_sid", "2", "rtcdc.label_length", "9",
                        "@rtcdc.protocol", WireCheck.hex("proto".getBytes(StandardCharsets.US_ASCII))),
                "the packet as built"));
        capture.intend(Intent.count("not latin-1", "sctp.data", map("@rtcdc.label", latin1), 0, map(),
                "the packet as built"));
        capture.intend(Intent.one("text", "sctp.data", map("sctp.data_tsn_raw", "101"),
                map("@data.data", WireCheck.hex("hi".getBytes(StandardCharsets.US_ASCII)), "@rtcdc.label", "absent"),
                "the packet as built"));
        capture.close();
        var report = WireCheck.check(capture, tshark, List.of(), Map.of(), List.of("-x"));
        report.assertClean();
        var plain = WireDecode.units(tshark.dissect(capture.pcap(), List.of()));
        var raw = WireDecode.units(tshark.dissect(capture.pcap(), List.of("-x")));
        assertEquals(plain.size(), raw.size(), "-x adds no unit");
        for (var index = 0; index < plain.size(); index++) {
            for (var field : plain.get(index).fields().entrySet()) {
                assertEquals(field.getValue(), raw.get(index).all(field.getKey()), "field " + field.getKey()
                        + " of " + plain.get(index) + " reads the same with -x");
            }
        }
    }

    @Test
    @DisplayName("reports planted breaks of the DCEP rules, one each")
    void dcepPlanted() throws Exception {
        var tshark = Tshark.require();
        var capture = Capture.open(Capture.directory(), "harness-dcep-planted");
        var client = new InetSocketAddress("10.0.0.1", 5000);
        var server = new InetSocketAddress("10.0.0.2", 5000);
        // an OPEN from the client on an odd stream, sent unordered
        capture.sctp(client, server, 1_000, sctp(data(true, 1, 3, 0, 50, open(0x00, 256, 0, "odd", ""))));
        capture.sctp(server, client, 2_000, sctp(data(false, 900, 3, 0, 50, new byte[]{2})));
        // a deprecated PPID, and an empty message of two bytes
        capture.sctp(client, server, 3_000, sctp(data(false, 2, 3, 1, 52, new byte[]{1, 2}),
                data(false, 3, 3, 2, 56, new byte[]{0, 0})));
        capture.close();
        var report = WireCheck.check(capture, tshark, DcepRules.rules("10.0.0.1", "10.0.0.2", Map.of(3L, true)),
                Map.of(), List.of());
        var rules = report.problems().stream().map(problem -> problem.substring(0, problem.indexOf(':')))
                .sorted().toList();
        assertEquals(List.of("dcep.deprecated-ppid", "dcep.empty-message", "dcep.ordered", "dcep.stream-parity"),
                rules, String.valueOf(report.problems()));
    }

    @Test
    @DisplayName("reads every intent back from the sidecar as it was written, escapes included")
    void sidecar() throws Exception {
        var intent = Intent.count("a;b=c\td", "sctp.data", map("x=y", "1;2", "data.data", "00:01"), 3,
                map("rtcdc.label", "tab\there\nline\\end"), "source; with = signs");
        assertEquals(intent, Intent.parse(intent.toLine()));
        var capture = Capture.open(Capture.directory(), "harness-sidecar");
        capture.intend(intent);
        capture.close();
        var lines = Files.readAllLines(capture.sidecar()).stream().filter(line -> !line.startsWith("#")).toList();
        assertEquals(List.of(intent), lines.stream().map(Intent::parse).toList());
    }

    @Test
    @DisplayName("keeps repeated JSON names in order")
    void json() {
        var tree = (JsonTree.Members) JsonTree.parse("{\"sctp\": {\"a\": \"1\"}, \"rtcdc\": {}, \"sctp\": {\"a\": \"2\"}}");
        assertEquals(List.of("sctp", "rtcdc", "sctp"), tree.stream().map(Map.Entry::getKey).toList());
        assertEquals("2", ((JsonTree.Members) tree.get(2).getValue()).first("a"));
    }

    @Test
    @DisplayName("compares numbers, bytes and text as the intents say")
    void values() {
        assertTrue(WireCheck.same("10", "0x000a"));
        assertTrue(WireCheck.same("68:69", "68:69"));
        assertFalse(WireCheck.same("68:69", "68:6a"));
        assertTrue(WireCheck.holds("has:0x8029", List.of("0x0006", "0x8029")));
        assertFalse(WireCheck.holds("0x0006", List.of("0x0006", "0x8029")), "one value is expected, two differ");
        assertTrue(WireCheck.holds("absent", List.of()));
    }
}
