package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.transport.SrtpTransport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// SRTP and SRTCP against FFmpeg's `srtp` implementation, which shares no code with Parley or its `srtp` library, at
/// the version `tools/oracles/oracles.tsv` pins ([Oracle]), over UDP on the loopback interface with RTP and RTCP on
/// consecutive ports.
///
/// FFmpeg implements the two suites `AES_CM_128_HMAC_SHA1_80` and `AES_CM_128_HMAC_SHA1_32`, keyed by SDES, without
/// a key derivation rate, MKI or AES-GCM. For each suite, a stream from sequence number 0 and one that crosses
/// `2^16`, in both directions:
/// - FFmpeg's RTP muxer protects a PCMU stream (RFC 3551) with an RTCP sender report first and a BYE last; every
///   datagram must be byte for byte [ReferenceSrtp]'s protection of what it unprotects to (FFmpeg and the
///   reference agree), Parley must deliver exactly those plain packets in order, and the payloads must be the input;
/// - Parley protects a PCMU stream with compound sender reports and a final BYE; FFmpeg's SDP input must
///   authenticate every packet (no `HMAC mismatch`), end on Parley's SRTCP BYE, and write exactly the payloads
///   Parley sent.
///
/// FFmpeg gets `AES_CM_128_HMAC_SHA1_32` under its RFC 5764 name, since under the SDES name it tags SRTCP with 32
/// bits instead of RFC 4568's 80; the two cases under the SDES name are the difference `ffmpeg.sdes-32-srtcp-tag` of
/// [MatrixDifferences]. The run is accounted by [CaseLedger] (`target/harness/srtp-matrix-ffmpeg.tsv`); the FFmpeg
/// logs are kept under `target/matrix-logs`.
@Tag("matrix")
@DisplayName("SRTP and SRTCP against FFmpeg")
class SrtpFfmpegMatrixTest {
    private static final CaseLedger LEDGER = new CaseLedger("srtp-matrix-ffmpeg");
    private static final Path LOGS = Path.of("target", "matrix-logs");
    private static final HexFormat HEX = HexFormat.of();

    /// The pause before Parley's BYE, in milliseconds: longer than FFmpeg's RTP demuxer holds a packet behind a gap
    /// in its reorder queue (its `max_delay`, a fraction of a second by default), so every packet sent before the
    /// BYE has been written or reported missing when the BYE ends the input.
    private static final long BYE_PAUSE = 1000;

    /// The lines of FFmpeg's debug output about RTP packets it missed or dropped.
    private static final java.util.regex.Pattern RECEPTION = java.util.regex.Pattern.compile(
            "(?i)RTP: (missed|dropping)|jitter buffer|received too late|HMAC mismatch");

    /// The suites FFmpeg's `libavformat/srtp.c` implements.
    private static final List<String> SUITES = List.of("AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32");

    /// The name FFmpeg is given each suite under: `AES_CM_128_HMAC_SHA1_32` under its RFC 5764 name, for which
    /// FFmpeg tags SRTCP with the 80 bits the table of RFC 4568 section 6.2 gives (the difference
    /// `ffmpeg.sdes-32-srtcp-tag` of `matrix-differences.tsv`).
    private static final java.util.Map<String, String> FFMPEG_NAMES = java.util.Map.of(
            "AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_80",
            "AES_CM_128_HMAC_SHA1_32", "SRTP_AES128_CM_HMAC_SHA1_32");

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    @TestFactory
    @DisplayName("FFmpeg's protection is Parley's input and Parley's protection is FFmpeg's input")
    Stream<DynamicTest> matrix() {
        var tests = new ArrayList<DynamicTest>();
        for (var suite : SUITES) {
            var ffmpegName = FFMPEG_NAMES.get(suite);
            for (var firstSequence : List.of(0, 65500)) {
                var start = firstSequence == 0 ? "from-zero" : "rollover";
                tests.add(LEDGER.test(suite + "/" + start + "/ffmpeg-protects",
                        () -> ffmpegProtects(suite, ffmpegName, firstSequence)));
                tests.add(LEDGER.test(suite + "/" + start + "/parley-protects",
                        () -> parleyProtects(suite, ffmpegName, firstSequence)));
            }
            if (!ffmpegName.equals(suite)) {
                MatrixDifferences.plan(LEDGER, suite + "/sdes-name/ffmpeg-protects",
                        () -> ffmpegProtects(suite, suite, 0)).ifPresent(tests::add);
                MatrixDifferences.plan(LEDGER, suite + "/sdes-name/parley-protects",
                        () -> parleyProtects(suite, suite, 0)).ifPresent(tests::add);
            }
        }
        return tests.stream();
    }

    /// FFmpeg protects, Parley and the reference unprotect.
    private static void ffmpegProtects(String suite, String ffmpegName, int firstSequence) throws Exception {
        var ffmpeg = Oracle.FFMPEG.require();
        var directory = Files.createTempDirectory("parley-matrix-ffmpeg");
        try {
            ffmpegProtects(suite, ffmpegName, firstSequence, ffmpeg, directory);
        } finally {
            ToolProcess.deleteTree(directory);
        }
    }

    /// Runs the case with its files in `directory`.
    private static void ffmpegProtects(String suite, String ffmpegName, int firstSequence, Path ffmpeg, Path directory)
            throws Exception {
        // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
        var random = new Random(suite.hashCode() ^ firstSequence);
        var reference = ReferenceSrtp.Suite.valueOf(suite);
        var remote = SrtpMatrixTest.keyOf(reference, random);
        var local = SrtpMatrixTest.keyOf(reference, random);
        var input = new byte[12000];
        random.nextBytes(input);
        var inputFile = directory.resolve("in.ul");
        Files.write(inputFile, input);
        var ssrc = 0x10000000L + random.nextInt(0x7FFFFFFF - 0x10000000);
        try (var udp = UdpPath.openPair()) {
            var tee = new Tee(udp);
            var transport = SrtpTransport.sdes(tee, SdesCrypto.parse(line(suite, local)),
                    SdesCrypto.parse(line(suite, remote)));
            var rtp = new MatrixPackets.Collector();
            var rtcp = new MatrixPackets.Collector();
            transport.setRtpReceiver(rtp);
            transport.setRtcpReceiver(rtcp);
            try {
                var log = LOGS.resolve("ffmpeg-protects-" + suite + "-" + firstSequence + ".log");
                Files.createDirectories(LOGS);
                try (var process = ToolProcess.start(ffmpeg, List.of("-hide_banner", "-nostdin", "-v", "warning",
                        "-re", "-f", "mulaw", "-ar", "8000", "-ac", "1", "-i", inputFile.toString(), "-c:a", "copy",
                        "-f", "rtp", "-ssrc", String.valueOf(ssrc), "-seq", String.valueOf(firstSequence),
                        "-rtpflags", "send_bye", "-srtp_out_suite", ffmpegName, "-srtp_out_params",
                        Base64.getEncoder().encodeToString(ReferenceSrtp.concat(remote[0], remote[1])),
                        "srtp://127.0.0.1:" + udp.port()), log)) {
                    assertTrue(process.await(output -> !process.alive(), Duration.ofSeconds(60)),
                            "FFmpeg did not finish");
                }
                // the last datagrams are on their way through the reader threads
                Thread.sleep(500);
                var context = new ReferenceSrtp.Context(reference, remote[0], remote[1], 0,
                        ReferenceSrtp.Options.DEFAULT);
                var estimators = new HashMap<Long, ReferenceSrtp.RolloverEstimator>();
                var expectedRtp = new ArrayList<byte[]>();
                var expectedRtcp = new ArrayList<byte[]>();
                var payloads = new java.io.ByteArrayOutputStream();
                for (var wire : tee.inbound) {
                    if (isRtcp(wire)) {
                        var plain = context.unprotectRtcp(wire);
                        assertArrayEquals(hex(context.protectRtcp(plain, context.rtcpIndexOf(wire))), hex(wire),
                                "FFmpeg's SRTCP packet against the reference's protection of it");
                        expectedRtcp.add(plain);
                    } else {
                        var packetSsrc = ReferenceSrtp.rtpSsrc(wire);
                        var sequence = ReferenceSrtp.rtpSequence(wire);
                        var estimator = estimators.computeIfAbsent(packetSsrc,
                                key -> new ReferenceSrtp.RolloverEstimator(0));
                        var roc = estimator.guess(sequence);
                        var plain = context.unprotectRtp(wire, roc);
                        estimator.accept(sequence, roc);
                        assertArrayEquals(hex(context.protectRtp(plain, roc)), hex(wire),
                                "FFmpeg's SRTP packet " + sequence + " against the reference's protection of it");
                        expectedRtp.add(plain);
                        payloads.writeBytes(java.util.Arrays.copyOfRange(plain, ReferenceSrtp.rtpHeaderLength(plain),
                                plain.length));
                    }
                }
                assertFalse(expectedRtp.isEmpty(), "FFmpeg sent no RTP");
                assertTrue(expectedRtcp.size() >= 2, "FFmpeg sent " + expectedRtcp.size()
                        + " RTCP packets, a sender report first and a BYE last were expected");
                if (firstSequence > 0) {
                    assertTrue(estimators.values().stream().allMatch(estimator -> estimator.guess(0) >= 1),
                            "the stream did not cross 2^16");
                }
                assertArrayEquals(input, payloads.toByteArray(), "the payloads FFmpeg sent against its input");
                same("RTP", expectedRtp, rtp.packets);
                same("RTCP", expectedRtcp, rtcp.packets);
                assertEquals(0, transport.statistics().authenticationFailures(), "Parley's authentication failures");
            } finally {
                transport.close();
            }
        }
    }

    /// Parley protects, FFmpeg unprotects.
    private static void parleyProtects(String suite, String ffmpegName, int firstSequence) throws Exception {
        var ffmpeg = Oracle.FFMPEG.require();
        var directory = Files.createTempDirectory("parley-matrix-ffmpeg");
        try {
            parleyProtects(suite, ffmpegName, firstSequence, ffmpeg, directory);
        } finally {
            ToolProcess.deleteTree(directory);
        }
    }

    /// Runs the case with its files in `directory`.
    private static void parleyProtects(String suite, String ffmpegName, int firstSequence, Path ffmpeg, Path directory)
            throws Exception {
        // seed: fixed per case, so a mismatch of a byte-exact comparison replays with the same packets and keys
        var random = new Random(~suite.hashCode() ^ firstSequence);
        var reference = ReferenceSrtp.Suite.valueOf(suite);
        var local = SrtpMatrixTest.keyOf(reference, random);
        var remote = SrtpMatrixTest.keyOf(reference, random);
        var port = freeEvenPort();
        var sdp = directory.resolve("in.sdp");
        Files.writeString(sdp, String.join("\r\n", "v=0", "o=- 0 0 IN IP4 127.0.0.1", "s=parley-matrix",
                "c=IN IP4 127.0.0.1", "t=0 0", "m=audio " + port + " RTP/SAVP 0", "a=rtpmap:0 PCMU/8000",
                "a=crypto:" + line(ffmpegName, local), ""), StandardCharsets.US_ASCII);
        var output = directory.resolve("out.ul");
        var log = LOGS.resolve("parley-protects-" + suite + "-" + firstSequence + ".log");
        Files.createDirectories(LOGS);
        var sent = new java.io.ByteArrayOutputStream();
        try (var udp = UdpPath.openPair();
             var process = ToolProcess.start(ffmpeg, List.of("-hide_banner", "-nostdin", "-v", "debug",
                     "-protocol_whitelist", "file,udp,rtp,srtp", "-i", sdp.toString(), "-c", "copy", "-f", "mulaw",
                     "-y", output.toString()), log)) {
            // FFmpeg logs the receive buffer of each of its two sockets once it bound them
            assertTrue(process.await(text -> text.split("end receive buffer size reported", -1).length > 2,
                    Duration.ofSeconds(20)), "FFmpeg did not bind its sockets");
            udp.connect(port);
            var tee = new Tee(udp);
            var transport = SrtpTransport.sdes(tee, SdesCrypto.parse(line(suite, local)),
                    SdesCrypto.parse(line(suite, remote)));
            try {
                var ssrc = 0x20000000L + random.nextInt(0x3FFFFFFF);
                var sequence = firstSequence;
                var context = new ReferenceSrtp.Context(reference, local[0], local[1], 0,
                        ReferenceSrtp.Options.DEFAULT);
                var roc = 0L;
                var rtcpIndex = 0L;
                for (var packet = 0; packet < 120; packet++) {
                    if (packet % 40 == 0) {
                        var report = MatrixPackets.compound(ssrc, random);
                        // a compound of a sender report and an SDES CNAME, without the BYE of the generator
                        report = java.util.Arrays.copyOf(report, report.length - 8);
                        transport.sendRtcp(ByteBuffer.wrap(report.clone()));
                        assertArrayEquals(hex(context.protectRtcp(report, rtcpIndex++)), hex(tee.outbound.getLast()),
                                "Parley's SRTCP packet against the reference");
                    }
                    var payload = new byte[160];
                    random.nextBytes(payload);
                    var plain = ReferenceSrtp.concat(new byte[]{(byte) 0x80, (byte) (packet == 0 ? 0x80 : 0x00)},
                            ReferenceSrtp.bigEndian(sequence, 2), ReferenceSrtp.bigEndian(160L * packet, 4),
                            ReferenceSrtp.bigEndian(ssrc, 4), payload);
                    transport.sendRtp(ByteBuffer.wrap(plain.clone()));
                    assertArrayEquals(hex(context.protectRtp(plain, roc)), hex(tee.outbound.getLast()),
                            "Parley's SRTP packet " + sequence + " against the reference");
                    sent.writeBytes(payload);
                    if (sequence == 0xFFFF) {
                        sequence = 0;
                        roc++;
                    } else {
                        sequence++;
                    }
                    Thread.sleep(5);
                }
                // FFmpeg ends on the BYE, and what is then still on its way over the loopback interface or held in
                // its RTP reorder queue (which holds a packet behind a gap for up to its max_delay) is never
                // written; the pause lets every RTP packet arrive and leave the queue before the BYE does
                Thread.sleep(BYE_PAUSE);
                var bye = ReferenceSrtp.concat(MatrixPackets.senderReport(ssrc, random),
                        new byte[]{(byte) 0x81, (byte) 203, 0, 1}, ReferenceSrtp.bigEndian(ssrc, 4));
                transport.sendRtcp(ByteBuffer.wrap(bye.clone()));
                assertTrue(process.await(text -> !process.alive(), Duration.ofSeconds(20)),
                        "FFmpeg did not end on Parley's SRTCP BYE");
            } finally {
                transport.close();
            }
            var text = process.output();
            assertTrue(text.contains("Received BYE"), "FFmpeg did not report Parley's BYE\n" + text);
            assertFalse(text.contains("HMAC mismatch"), "FFmpeg refused a tag of Parley's\n" + text);
            assertTrue(text.contains("Exiting with exit code 0"), "FFmpeg failed\n" + text);
        }
        var written = Files.readAllBytes(output);
        var ffmpegOutput = Files.readString(log, StandardCharsets.UTF_8);
        assertArrayEquals(sent.toByteArray(), written, () -> "the payloads FFmpeg wrote; Parley's packets it did not "
                + "write, by sequence number: " + unwritten(sent.toByteArray(), written, firstSequence)
                + receptionCause(ffmpegOutput));
    }

    /// {@return what FFmpeg's debug output says about packets it did not receive or dropped, as the cause of a
    /// payload it did not write, or an empty string when it says nothing}
    ///
    /// FFmpeg's RTP demuxer reports a gap in the sequence numbers it received (`RTP: missed N packets`) and a packet
    /// it dropped for arriving after its reorder queue moved past it (`RTP: dropping old packet received too
    /// late`). Every datagram Parley sent equals the reference's protection of it, checked as it was sent, so such a
    /// line names the path or FFmpeg's queue, not Parley, as the cause.
    static String receptionCause(String log) {
        var lines = log.lines().filter(line -> RECEPTION.matcher(line).find()).toList();
        if (lines.isEmpty()) {
            return "";
        }
        return "; FFmpeg reports packets it did not receive or dropped, so the cause is the loopback path or "
                + "FFmpeg's reorder queue, not Parley's protection, which matched the reference packet by packet:\n"
                + String.join("\n", lines);
    }

    /// {@return the sequence numbers of the 160-octet payloads of `sent` that `written` lacks, matched in order}
    private static List<Integer> unwritten(byte[] sent, byte[] written, int firstSequence) {
        var missing = new ArrayList<Integer>();
        var at = 0;
        for (var packet = 0; packet * 160 < sent.length; packet++) {
            var payload = java.util.Arrays.copyOfRange(sent, packet * 160, packet * 160 + 160);
            if (at + 160 <= written.length
                    && java.util.Arrays.equals(payload, java.util.Arrays.copyOfRange(written, at, at + 160))) {
                at += 160;
            } else {
                missing.add((firstSequence + packet) & 0xFFFF);
            }
        }
        return missing;
    }

    /// {@return the value of an `a=crypto` attribute of tag 1 (RFC 4568 section 9.1)}
    private static String line(String suite, byte[][] key) {
        return "1 " + suite + " inline:" + Base64.getEncoder().encodeToString(ReferenceSrtp.concat(key[0], key[1]));
    }

    /// {@return whether a datagram is RTCP, by its second octet (RFC 5761 section 4)}
    private static boolean isRtcp(byte[] datagram) {
        return datagram.length > 1 && (datagram[1] & 0xFF) >= 192 && (datagram[1] & 0xFF) <= 223;
    }

    private static void same(String kind, List<byte[]> expected, List<byte[]> delivered) {
        assertEquals(expected.size(), delivered.size(), kind + " packets Parley delivered");
        for (var packet = 0; packet < expected.size(); packet++) {
            assertArrayEquals(hex(expected.get(packet)), hex(delivered.get(packet)), kind + " packet " + packet);
        }
    }

    private static char[] hex(byte[] bytes) {
        return HEX.formatHex(bytes).toCharArray();
    }

    /// {@return an even port whose next port is also free on the loopback interface a moment ago}
    private static int freeEvenPort() throws IOException {
        try (var probe = UdpPath.openPair()) {
            return probe.port();
        }
    }

    /// A datagram path that keeps a copy of every datagram crossing it in either direction.
    static final class Tee implements DatagramTransport {
        private final DatagramTransport lower;

        /// The datagrams received, in arrival order.
        final List<byte[]> inbound = new CopyOnWriteArrayList<>();

        /// The datagrams sent, in order.
        final List<byte[]> outbound = new CopyOnWriteArrayList<>();

        Tee(DatagramTransport lower) {
            this.lower = lower;
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            outbound.add(MatrixPackets.bytes(datagram));
            lower.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            lower.setReceiver((packet, arrival) -> {
                inbound.add(MatrixPackets.bytes(packet));
                receiver.receive(packet, arrival);
            });
        }

        @Override
        public int maxDatagramSize() {
            return lower.maxDatagramSize();
        }

        @Override
        public void close() {
        }
    }
}
