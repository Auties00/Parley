package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/// Parley's [SrtpTransport] against [ReferenceSrtp], the SRTP of the RFCs the matrix checks with their vectors, in
/// both directions: every packet Parley protects must be byte for byte the reference's protection of the same plain
/// packet under the same index and must authenticate at the reference, and every packet the reference protects must
/// come out of Parley as the plain packet it was.
///
/// The cases cover every suite of both, under application keys ([SrtpTransport#keyed]) with key derivation rates of
/// none, `2^4` and `2^16` packets, and the SDES keying ([SrtpTransport#sdes]) with `a=crypto` lines written here
/// from the grammar of RFC 4568 section 9.1, carrying each session parameter of section 6.3 and a lifetime. The
/// streams start at sequence number 0 and just under `2^16` (a rollover), from a seeded rollover counter, with
/// several SSRCs interleaved (0 and `2^32 - 1` among them), every header shape (CSRCs, one- and two-byte header
/// extensions), payloads from empty to 1200 octets, compound RTCP and reduced-size RTCP (RFC 5506). The session
/// keys of the RFC 3711 B.3 and RFC 6188 section 7.2 master keys are taken from the RFC text, so those cases do not
/// depend on the reference's key derivation. The run is accounted by [CaseLedger]
/// (`target/harness/srtp-matrix-reference.tsv`).
@Tag("harness")
@DisplayName("SRTP and SRTCP against the reference of the RFCs")
class SrtpMatrixTest {
    private static final CaseLedger LEDGER = new CaseLedger("srtp-matrix-reference");
    private static final HexFormat HEX = HexFormat.of();

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// One packet of a scenario: RTP with the rollover counter its sender protects it under, or compound RTCP.
    ///
    /// @param rtcp  whether the packet is RTCP
    /// @param plain the plain packet
    /// @param roc   the rollover counter of an RTP packet
    record Packet(boolean rtcp, byte[] plain, long roc) {
    }

    /// A sequence of packets, with the rollover counters a receiver is seeded with before the first packet.
    ///
    /// @param name    the case name
    /// @param packets the packets in sending order
    /// @param seeds   the rollover counter each seeded SSRC starts from
    record Scenario(String name, List<Packet> packets, Map<Long, Long> seeds) {
    }

    /// Builds the packets of RTP streams, keeping the rollover counter of each the way its sender does.
    static final class Streams {
        private final Random random;
        private final List<Packet> packets = new ArrayList<>();
        private final Map<Long, Integer> sequence = new HashMap<>();
        private final Map<Long, Long> roc = new HashMap<>();
        private final Map<Long, Long> seeds = new HashMap<>();
        private int shape;

        Streams(long seed) {
            // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
            this.random = new Random(seed);
        }

        /// Starts a stream at `firstSequence` under `firstRoc`, seeding the receiver when `firstRoc` is not 0.
        Streams start(long ssrc, int firstSequence, long firstRoc) {
            sequence.put(ssrc, firstSequence);
            roc.put(ssrc, firstRoc);
            if (firstRoc != 0) {
                seeds.put(ssrc, firstRoc);
            }
            return this;
        }

        /// Adds `count` RTP packets of a stream, cycling the header shapes and payload lengths.
        Streams rtp(long ssrc, int count) {
            var lengths = new int[]{0, 1, 16, 160, 1200, 37};
            for (var packet = 0; packet < count; packet++) {
                var number = sequence.get(ssrc);
                var shapes = MatrixPackets.HeaderShape.values();
                var plain = MatrixPackets.rtp(ssrc, number, 3000L * number, shapes[shape % shapes.length],
                        lengths[shape % lengths.length], random);
                shape++;
                packets.add(new Packet(false, plain, roc.get(ssrc)));
                if (number == 0xFFFF) {
                    sequence.put(ssrc, 0);
                    roc.put(ssrc, roc.get(ssrc) + 1);
                } else {
                    sequence.put(ssrc, number + 1);
                }
            }
            return this;
        }

        /// Adds an RTCP packet.
        Streams rtcp(byte[] plain) {
            packets.add(new Packet(true, plain, 0));
            return this;
        }

        Scenario build(String name) {
            return new Scenario(name, List.copyOf(packets), Map.copyOf(seeds));
        }
    }

    /// {@return the scenarios every keying runs}
    static List<Scenario> scenarios() {
        var a = 0x11223344L;
        var b = 0xFFFFFFFFL;
        var c = 0L;
        var scenarios = new ArrayList<Scenario>();
        scenarios.add(new Streams(1).start(a, 0, 0).rtp(a, 40).build("from-zero"));
        scenarios.add(new Streams(2).start(a, 65500, 0).rtp(a, 72).build("rollover"));
        scenarios.add(new Streams(3).start(a, 65530, 7).rtp(a, 24).build("seeded-roc"));
        var interleaved = new Streams(4).start(a, 100, 0).start(b, 65534, 0).start(c, 30000, 0);
        for (var round = 0; round < 8; round++) {
            interleaved.rtp(a, 2).rtp(b, 1).rtp(c, 3);
        }
        scenarios.add(interleaved.build("ssrc-change"));
        // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
        var random = new Random(5);
        var compound = new Streams(6).start(a, 500, 0).rtp(a, 3);
        for (var round = 0; round < 6; round++) {
            compound.rtcp(MatrixPackets.senderReport(a, random)).rtcp(MatrixPackets.compound(b, random)).rtp(a, 1);
        }
        scenarios.add(compound.build("rtcp-compound"));
        var reduced = new Streams(7).start(a, 900, 0).rtp(a, 2);
        for (var round = 0; round < 6; round++) {
            reduced.rtcp(MatrixPackets.reducedSize(c, a, 900 + round)).rtcp(MatrixPackets.reducedSize(a, c, round));
        }
        scenarios.add(reduced.rtcp(MatrixPackets.senderReport(a, random)).build("rtcp-reduced-size"));
        return scenarios;
    }

    @TestFactory
    @DisplayName("application keys: every suite, key derivation rate, scenario and direction")
    Stream<DynamicTest> keyed() {
        var tests = new ArrayList<DynamicTest>();
        for (var suite : SrtpCryptoSuite.values()) {
            var reference = ReferenceSrtp.Suite.valueOf(suite.name());
            for (var kdr : List.of(0L, 1L << 4, 1L << 16)) {
                for (var scenario : scenarios()) {
                    for (var parleySends : List.of(true, false)) {
                        var id = "keyed/" + suite + "/kdr=" + kdr + "/" + scenario.name() + "/"
                                + (parleySends ? "parley-protects" : "parley-unprotects");
                        var seed = id.hashCode();
                        tests.add(LEDGER.test(id, () -> {
                            // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
                            var random = new Random(seed);
                            var local = keyOf(reference, random);
                            var remote = keyOf(reference, random);
                            var capture = new MatrixPackets.Capture();
                            var transport = SrtpTransport.keyed(capture, SrtpKeying.directional(
                                    new SrtpMasterKey(suite, local[0], local[1], kdr),
                                    new SrtpMasterKey(suite, remote[0], remote[1], kdr)), SrtpOptions.DEFAULT);
                            try {
                                if (parleySends) {
                                    protects(transport, capture, scenario, new ReferenceSrtp.Context(reference,
                                            local[0], local[1], kdr, ReferenceSrtp.Options.DEFAULT));
                                } else {
                                    unprotects(transport, capture, scenario, new ReferenceSrtp.Context(reference,
                                            remote[0], remote[1], kdr, ReferenceSrtp.Options.DEFAULT), true);
                                }
                            } finally {
                                transport.close();
                            }
                        }));
                    }
                }
            }
            tests.add(LEDGER.test("keyed/" + suite + "/srtcp-index-from-zero", () -> {
                // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
                var random = new Random(suite.ordinal());
                var local = keyOf(reference, random);
                var remote = keyOf(reference, random);
                var capture = new MatrixPackets.Capture();
                var transport = SrtpTransport.keyed(capture, SrtpKeying.directional(
                        SrtpMasterKey.of(suite, local[0], local[1]), SrtpMasterKey.of(suite, remote[0], remote[1])),
                        SrtpOptions.DEFAULT);
                var context = new ReferenceSrtp.Context(reference, local[0], local[1], 0,
                        ReferenceSrtp.Options.DEFAULT);
                try {
                    var indexes = new ArrayList<Long>();
                    for (var packet = 0; packet < 3; packet++) {
                        transport.sendRtcp(ByteBuffer.wrap(MatrixPackets.senderReport(0x5EED, random)));
                        indexes.add(context.rtcpIndexOf(capture.sent.getLast()));
                    }
                    // RFC 3711 section 3.4: the SRTCP index MUST be set to zero before the first SRTCP packet is
                    // sent, and MUST be incremented by one after each SRTCP packet is sent
                    assertEquals(List.of(0L, 1L, 2L), indexes, "the SRTCP indexes of the first three packets");
                } finally {
                    transport.close();
                }
            }));
        }
        tests.addAll(printedSessionKeys());
        return tests.stream();
    }

    /// The cases keyed with the master keys of RFC 3711 appendix B.3 and RFC 6188 section 7.2, whose RTP session
    /// keys the RFCs print: the reference is keyed with those printed session keys, not with its own derivation.
    private static List<DynamicTest> printedSessionKeys() {
        record Vector(String name, List<SrtpCryptoSuite> suites, String masterKey, String masterSalt,
                      String cipherKey, String cipherSalt, String authKey) {
        }
        var vectors = List.of(
                new Vector("rfc3711-B.3", List.of(SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
                        SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_32),
                        "E1F97A0D3E018BE0D64FA32C06DE4139", "0EC675AD498AFEEBB6960B3AABE6",
                        "C61E7A93744F39EE10734AFE3FF7A087", "30CBBC08863D8C85D49DB34A9AE1",
                        // the first 160 bits of the auth key the appendix prints, the HMAC-SHA1 key length
                        "CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"),
                new Vector("rfc6188-7.2", List.of(SrtpCryptoSuite.AES_256_CM_HMAC_SHA1_80,
                        SrtpCryptoSuite.AES_256_CM_HMAC_SHA1_32),
                        "f0f04914b513f2763a1b1fa130f10e2998f6f6e43e4309d1e622a0e332b9f1b6",
                        "3b04803de51ee7c96423ab5b78d2",
                        "5ba1064e30ec51613cad926c5a28ef731ec7fb397f70a960653caf06554cd8c4",
                        "fa31791685ca444a9e07c6c64e93", "fd9c32d39ed5fbb5a9dc96b30818454d1313dc05"));
        var tests = new ArrayList<DynamicTest>();
        for (var vector : vectors) {
            for (var suite : vector.suites()) {
                for (var scenario : scenarios()) {
                    if (scenario.packets().stream().anyMatch(Packet::rtcp)) {
                        // the RFCs print no SRTCP session keys
                        continue;
                    }
                    for (var parleySends : List.of(true, false)) {
                        var id = "printed-session-keys/" + vector.name() + "/" + suite + "/" + scenario.name() + "/"
                                + (parleySends ? "parley-protects" : "parley-unprotects");
                        tests.add(LEDGER.test(id, () -> {
                            var master = SrtpMasterKey.of(suite, hex(vector.masterKey()), hex(vector.masterSalt()));
                            // Parley refuses one key for both directions, so the direction not under test gets
                            // another
                            // seed: fixed per case, so a mismatch replays with the same packets and keys
                            var other = keyOf(ReferenceSrtp.Suite.valueOf(suite.name()), new Random(id.hashCode()));
                            var otherKey = SrtpMasterKey.of(suite, other[0], other[1]);
                            var capture = new MatrixPackets.Capture();
                            var transport = SrtpTransport.keyed(capture, parleySends
                                    ? SrtpKeying.directional(master, otherKey)
                                    : SrtpKeying.directional(otherKey, master), SrtpOptions.DEFAULT);
                            var context = ReferenceSrtp.Context.ofSessionKeys(
                                    ReferenceSrtp.Suite.valueOf(suite.name()),
                                    new ReferenceSrtp.SessionKeys(hex(vector.cipherKey()), hex(vector.cipherSalt()),
                                            hex(vector.authKey())), ReferenceSrtp.Options.DEFAULT);
                            try {
                                if (parleySends) {
                                    protects(transport, capture, scenario, context);
                                } else {
                                    unprotects(transport, capture, scenario, context, true);
                                }
                            } finally {
                                transport.close();
                            }
                        }));
                    }
                }
            }
        }
        return tests;
    }

    /// The SDES line shapes of the matrix: the session parameters of RFC 4568 section 6.3 and a lifetime.
    ///
    /// @param name       the case name
    /// @param lifetime   the lifetime field after the key (`|2^20`), or empty
    /// @param parameters the session parameters, in the order written
    /// @param kdr        the key derivation rate the parameters name
    /// @param options    what the parameters make the reference do
    record LineShape(String name, String lifetime, List<String> parameters, long kdr, ReferenceSrtp.Options options) {
    }

    /// {@return the line shapes}
    static List<LineShape> lineShapes() {
        var none = ReferenceSrtp.Options.DEFAULT;
        var empty = new byte[0];
        return List.of(
                new LineShape("plain", "", List.of(), 0, none),
                new LineShape("kdr=1", "", List.of("KDR=1"), 2, none),
                new LineShape("kdr=4", "", List.of("KDR=4"), 16, none),
                new LineShape("kdr=16", "", List.of("KDR=16"), 1 << 16, none),
                new LineShape("kdr=24", "", List.of("KDR=24"), 1 << 24, none),
                new LineShape("unencrypted-srtp", "", List.of("UNENCRYPTED_SRTP"), 0,
                        new ReferenceSrtp.Options(false, true, true, empty)),
                new LineShape("unencrypted-srtcp", "", List.of("UNENCRYPTED_SRTCP"), 0,
                        new ReferenceSrtp.Options(true, false, true, empty)),
                new LineShape("unauthenticated-srtp", "", List.of("UNAUTHENTICATED_SRTP"), 0,
                        new ReferenceSrtp.Options(true, true, false, empty)),
                new LineShape("all-three", "", List.of("UNENCRYPTED_SRTP", "UNENCRYPTED_SRTCP",
                        "UNAUTHENTICATED_SRTP"), 0, new ReferenceSrtp.Options(false, false, false, empty)),
                new LineShape("kdr=4+unencrypted-srtcp", "", List.of("KDR=4", "UNENCRYPTED_SRTCP"), 16,
                        new ReferenceSrtp.Options(true, false, true, empty)),
                new LineShape("lifetime=2^20", "|2^20", List.of(), 0, none),
                new LineShape("lifetime-decimal", "|1048576", List.of(), 0, none),
                new LineShape("wsh=128", "", List.of("WSH=128"), 0, none),
                new LineShape("fec-order=fec-srtp", "", List.of("FEC_ORDER=FEC_SRTP"), 0, none));
    }

    /// The SDES crypto suite names RFC 4568 section 6.2, RFC 6188 section 6 and RFC 7714 section 14.1 register.
    static final List<String> SDES_SUITES = List.of("AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32",
            "F8_128_HMAC_SHA1_80", "AES_192_CM_HMAC_SHA1_80", "AES_192_CM_HMAC_SHA1_32", "AES_256_CM_HMAC_SHA1_80",
            "AES_256_CM_HMAC_SHA1_32", "AEAD_AES_128_GCM", "AEAD_AES_256_GCM");

    @TestFactory
    @DisplayName("SDES: every registered suite Parley implements, every session parameter, both directions")
    Stream<DynamicTest> sdes() {
        var tests = new ArrayList<DynamicTest>();
        var scenario = sdesScenario();
        for (var name : SDES_SUITES) {
            if (List.of(SrtpCryptoSuite.values()).stream().noneMatch(suite -> suite.name().equals(name))) {
                LEDGER.reject("sdes/" + name, "Parley and its srtp library implement no " + name
                        + ", so none of its line shapes applies");
                continue;
            }
            for (var shape : lineShapes()) {
                for (var parleySends : List.of(true, false)) {
                    var id = "sdes/" + name + "/" + shape.name() + "/"
                            + (parleySends ? "parley-protects" : "parley-unprotects");
                    var implemented = List.of(SrtpCryptoSuite.values()).stream()
                            .anyMatch(suite -> suite.name().equals(name));
                    if (!implemented) {
                        continue;
                    }
                    var reference = ReferenceSrtp.Suite.valueOf(name);
                    var options = shape.options();
                    if (reference.transform == ReferenceSrtp.Transform.AES_GCM
                            && (!options.encryptRtp() || !options.authenticateRtp())) {
                        LEDGER.reject(id, "RFC 7714 defines no AES-GCM SRTP without encryption or without its tag");
                        continue;
                    }
                    if (MatrixDifferences.covering(id).isPresent()) {
                        MatrixDifferences.plan(LEDGER, id, () -> {
                        }).ifPresent(tests::add);
                        continue;
                    }
                    var seed = id.hashCode();
                    tests.add(LEDGER.test(id, () -> {
                        // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
                        var random = new Random(seed);
                        var local = keyOf(reference, random);
                        var remote = keyOf(reference, random);
                        var localLine = SdesCrypto.parse(line(1, name, local, shape));
                        var remoteLine = SdesCrypto.parse(line(2, name, remote, shape));
                        var capture = new MatrixPackets.Capture();
                        var transport = SrtpTransport.sdes(capture, localLine, remoteLine);
                        try {
                            if (parleySends) {
                                protects(transport, capture, scenario, new ReferenceSrtp.Context(reference,
                                        local[0], local[1], shape.kdr(), options));
                            } else {
                                unprotects(transport, capture, scenario, new ReferenceSrtp.Context(reference,
                                        remote[0], remote[1], shape.kdr(), options), options.authenticateRtp());
                            }
                        } finally {
                            transport.close();
                        }
                    }));
                }
            }
        }
        return tests.stream();
    }

    /// {@return the scenario of the SDES cases: a stream that crosses `2^16` and compound and reduced-size RTCP}
    private static Scenario sdesScenario() {
        // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
        var random = new Random(8);
        var ssrc = 0x0BADCAFEL;
        var streams = new Streams(9).start(ssrc, 65520, 0).rtp(ssrc, 20);
        for (var round = 0; round < 4; round++) {
            streams.rtcp(MatrixPackets.compound(ssrc, random)).rtp(ssrc, 4)
                    .rtcp(MatrixPackets.reducedSize(ssrc, 1, round));
        }
        return streams.build("sdes");
    }

    /// {@return an `a=crypto` value (RFC 4568 section 9.1): `tag suite inline:key||salt[|lifetime] [params]`}
    static String line(int tag, String suite, byte[][] key, LineShape shape) {
        var text = new StringBuilder().append(tag).append(' ').append(suite).append(" inline:")
                .append(Base64.getEncoder().encodeToString(ReferenceSrtp.concat(key[0], key[1])))
                .append(shape.lifetime());
        for (var parameter : shape.parameters()) {
            text.append(' ').append(parameter);
        }
        return text.toString();
    }

    /// {@return a random master key and salt of a suite}
    static byte[][] keyOf(ReferenceSrtp.Suite suite, Random random) {
        var key = new byte[suite.keyLength];
        var salt = new byte[suite.saltLength];
        random.nextBytes(key);
        random.nextBytes(salt);
        return new byte[][]{key, salt};
    }

    /// Sends a scenario through Parley and checks every datagram against the reference.
    static void protects(SrtpTransport transport, MatrixPackets.Capture capture, Scenario scenario,
                         ReferenceSrtp.Context reference) throws Exception {
        for (var seed : scenario.seeds().entrySet()) {
            transport.seedSendRollover(seed.getKey(), seed.getValue());
        }
        var lastIndex = new HashMap<Long, Long>();
        var number = 0;
        for (var packet : scenario.packets()) {
            var before = capture.sent.size();
            if (packet.rtcp()) {
                transport.sendRtcp(ByteBuffer.wrap(packet.plain().clone()));
            } else {
                transport.sendRtp(ByteBuffer.wrap(packet.plain().clone()));
            }
            assertEquals(before + 1, capture.sent.size(), "packet " + number + " gave one datagram");
            var wire = capture.sent.getLast();
            if (packet.rtcp()) {
                var index = reference.rtcpIndexOf(wire);
                var ssrc = ReferenceSrtp.rtcpSsrc(packet.plain());
                var previous = lastIndex.put(ssrc, index);
                if (previous != null) {
                    // RFC 3711 section 3.4: incremented by one after each SRTCP packet
                    assertEquals(previous + 1, index, "SRTCP index of packet " + number);
                }
                // RFC 4568 section 6.3.2: the E flag is set on every encrypted SRTCP packet, clear on the others
                assertEquals(reference.suite().transform != ReferenceSrtp.Transform.NULL
                        && reference.options().encryptRtcp(), reference.rtcpEncrypted(wire),
                        "E flag of packet " + number);
                assertArrayEquals(hexOf(reference.protectRtcp(packet.plain(), index)), hexOf(wire),
                        "SRTCP packet " + number + " under index " + index);
                assertArrayEquals(packet.plain(), reference.unprotectRtcp(wire), "the reference unprotects "
                        + number);
            } else {
                assertArrayEquals(hexOf(reference.protectRtp(packet.plain(), packet.roc())), hexOf(wire),
                        "SRTP packet " + number + " (sequence " + ReferenceSrtp.rtpSequence(packet.plain())
                                + ", ROC " + packet.roc() + ")");
                assertArrayEquals(packet.plain(), reference.unprotectRtp(wire, packet.roc()),
                        "the reference unprotects " + number);
            }
            number++;
        }
    }

    /// Hands a scenario protected by the reference to Parley and checks that each packet comes out plain, in
    /// order, and that a packet with a changed tag (when the suite and session authenticate it) does not.
    static void unprotects(SrtpTransport transport, MatrixPackets.Capture capture, Scenario scenario,
                           ReferenceSrtp.Context reference, boolean rtpAuthenticated) {
        for (var seed : scenario.seeds().entrySet()) {
            transport.seedRollover(seed.getKey(), seed.getValue());
        }
        var rtp = new MatrixPackets.Collector();
        var rtcp = new MatrixPackets.Collector();
        transport.setRtpReceiver(rtp);
        transport.setRtcpReceiver(rtcp);
        var expectedRtp = new ArrayList<byte[]>();
        var expectedRtcp = new ArrayList<byte[]>();
        var rtcpIndex = new HashMap<Long, Long>();
        var number = 0;
        for (var packet : scenario.packets()) {
            byte[] wire;
            if (packet.rtcp()) {
                var ssrc = ReferenceSrtp.rtcpSsrc(packet.plain());
                var index = rtcpIndex.merge(ssrc, 0L, (old, zero) -> old + 1);
                wire = reference.protectRtcp(packet.plain(), index);
                expectedRtcp.add(packet.plain());
            } else {
                wire = reference.protectRtp(packet.plain(), packet.roc());
                expectedRtp.add(packet.plain());
            }
            if (number % 5 == 2 && (packet.rtcp() || rtpAuthenticated)) {
                var forged = wire.clone();
                forged[forged.length - 1] ^= 0x40;
                var counts = rtp.packets.size() + rtcp.packets.size();
                capture.inject(forged);
                assertEquals(counts, rtp.packets.size() + rtcp.packets.size(),
                        "a copy of packet " + number + " with a changed tag was delivered");
            }
            capture.inject(wire);
            number++;
        }
        assertSame("RTP", expectedRtp, rtp.packets);
        assertSame("RTCP", expectedRtcp, rtcp.packets);
    }

    /// Fails unless the delivered packets are the expected ones, in order.
    private static void assertSame(String kind, List<byte[]> expected, List<byte[]> delivered) {
        if (expected.size() != delivered.size()) {
            fail(kind + ": " + delivered.size() + " packets delivered, " + expected.size() + " sent");
        }
        for (var packet = 0; packet < expected.size(); packet++) {
            assertArrayEquals(hexOf(expected.get(packet)), hexOf(delivered.get(packet)),
                    kind + " packet " + packet + " as delivered");
        }
    }

    /// {@return the bytes as hexadecimal characters, so a mismatch prints readably}
    static char[] hexOf(byte[] bytes) {
        return HEX.formatHex(bytes).toCharArray();
    }

    private static byte[] hex(String text) {
        return HEX.parseHex(text.toLowerCase());
    }
}
