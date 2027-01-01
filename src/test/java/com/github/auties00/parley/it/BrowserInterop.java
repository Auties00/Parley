package com.github.auties00.parley.it;

import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelMessage;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsCipherSuite;
import com.github.auties00.parley.dtls.DtlsNamedGroup;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.Encoding;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.LocalVideoTrack;
import com.github.auties00.parley.peer.RemoteTrack;
import com.github.auties00.parley.peer.RemoteTrackMode;
import com.github.auties00.parley.peer.RtpSender;
import com.github.auties00.parley.peer.RtpTransceiver;
import com.github.auties00.parley.peer.SignalingState;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.turn.TestTurnServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static com.github.auties00.parley.it.BrowserPage.js;
import static com.github.auties00.parley.it.BrowserPage.number;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// The interop scenarios between Parley and a real browser (calls in both offer directions and both DTLS versions,
/// H.264, VP9 and AV1, simulcast both ways, TURN, ICE-TCP, ICE and DTLS restarts, NACK and RTX under loss, RED with
/// ULPFEC and flexfec-03 under loss, Opus in RED, congestion control on each side's feedback, mid-call renegotiation
/// (tracks added, replaced and removed, hold and resume from either side, a stopped section recycled, glare, a codec
/// switch), data channel modes, cryptex and DTMF), run once per browser by a subclass that names it and carries its tag; the
/// browser runs `peer.html`, driven with scripts through [BrowserPage], Parley sends fixtures recorded with WebCodecs,
/// a test skips itself when its browser is not configured, and a failure writes [InteropDiagnostics].
@Timeout(value = 120, unit = TimeUnit.SECONDS)
abstract class BrowserInterop {
    /// How long a test waits for the browser to report a state.
    static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// The tag of the DTLS restriction matrix, which CI runs in jobs of its own, so each fits its fork deadline.
    static final String DTLS_MATRIX = "browser-matrix";

    /// The browser under test.
    abstract Browser browser();

    /// The body of a scenario, with the browser's page open and Parley's connection created.
    @FunctionalInterface
    interface Scenario {
        void run(BrowserPage page, ParleyPeer parley) throws Exception;
    }

    /// Which side sends the first offer.
    enum Offerer {
        PARLEY, BROWSER
    }

    /// The video formats besides VP8 that the codec scenario runs, each with the capability Parley negotiates and
    /// the fixture it sends.
    enum VideoFormat {
        H264_MODE_0("video/H264", "h264.bin", Map.of("profile-level-id", "42e01f", "packetization-mode", "0")),
        H264_MODE_1("video/H264", "h264.bin", Map.of("profile-level-id", "42e01f", "packetization-mode", "1")),
        VP9("video/VP9", "vp9.bin", Map.of("profile-id", "0")),
        AV1("video/AV1", "av1.bin", Map.of("profile", "0"));

        private final String mimeType;
        private final String fixture;
        private final Map<String, String> parameters;

        VideoFormat(String mimeType, String fixture, Map<String, String> parameters) {
            this.mimeType = mimeType;
            this.fixture = fixture;
            this.parameters = parameters;
        }

        /// {@return whether `codec` is this format's capability}
        boolean matches(Codec codec) {
            if (!codec.mimeType().equalsIgnoreCase(mimeType)) {
                return false;
            }
            for (var entry : parameters.entrySet()) {
                var value = codec.formatParameters().get(entry.getKey());
                if (value == null || !value.equalsIgnoreCase(entry.getValue())) {
                    return false;
                }
            }
            return true;
        }

        /// {@return whether `data` is a key frame of this format carrying what a decoder starts from: an IDR slice
        /// with its sequence parameter set, a VP9 key frame header with the sync code, or an AV1 sequence header}
        boolean isDecodableKeyFrame(ByteBuffer data) {
            return switch (this) {
                case H264_MODE_0, H264_MODE_1 -> {
                    var types = nalTypes(data);
                    yield types.contains(5) && types.contains(7);
                }
                case VP9 -> data.remaining() > 4 && (data.get(data.position()) & 0xC4) == 0x80
                        && (data.get(data.position() + 1) & 0xff) == 0x49
                        && (data.get(data.position() + 2) & 0xff) == 0x83
                        && (data.get(data.position() + 3) & 0xff) == 0x42;
                case AV1 -> obuTypes(data).contains(1);
            };
        }
    }

    /// {@return every offerer with DTLS 1.2 and with DTLS 1.3}
    static Stream<Arguments> calls() {
        return Stream.of(Offerer.values()).flatMap(offerer -> Stream.of(Arguments.of(offerer, false),
                Arguments.of(offerer, true)));
    }

    @ParameterizedTest(name = "{0} offers, DTLS 1.3: {1}")
    @MethodSource("calls")
    @DisplayName("connects with Opus audio, VP8 video and a data channel in both directions")
    void call(Offerer offerer, boolean dtls13, TestInfo info) throws Exception {
        assumeTrue(!dtls13 || browser().forcesDtlsVersion(), browser().name() + " cannot be forced to DTLS 1.3");
        var version = dtls13 ? DtlsVersion.DTLS_1_3 : DtlsVersion.DTLS_1_2;
        var tap = new WireTapStack();
        scenario(info, new Browser.LaunchOptions(Optional.of(version), false, false), false,
                builder -> builder.dtlsVersions(Set.of(version)).networkStack(tap),
                (page, parley) -> exchangeAudioVideoAndData(page, parley, offerer, new BrowserChecks.Expected(
                        Optional.of(dtls13 ? "DTLS 1.3" : "DTLS 1.2"), Optional.empty(), Optional.empty(), true),
                        tap));
    }

    @Test
    @DisplayName("receives the page's synthetic canvas and WebAudio media, the source Safari uses")
    void syntheticMedia(TestInfo info) throws Exception {
        var tap = new WireTapStack();
        scenario(info, Browser.LaunchOptions.DEFAULT, true, builder -> builder.networkStack(tap),
                (page, parley) -> exchangeAudioVideoAndData(page, parley, Offerer.PARLEY,
                        BrowserChecks.Expected.any(true), tap));
    }

    /// Runs the call of [#call]: both sides send audio, video and text, and each checks what it received; then the
    /// browser must name what was negotiated, and, once both sides stopped sending, count what the other side
    /// counted, the browser's retransmissions counted by `tap`, and the wire must show no RTP packet of Parley's
    /// sent twice. Each of the three judgements runs whatever the ones before it found.
    private void exchangeAudioVideoAndData(BrowserPage page, ParleyPeer parley, Offerer offerer,
                                           BrowserChecks.Expected expected, WireTapStack tap) throws Exception {
        BrowserChecks.plan("negotiated", "counters", "sequences Parley's streams");
        var failures = new java.util.ArrayList<AssertionError>();
        var audio = LocalTrack.audio("parley-audio");
        var video = LocalTrack.video("parley-video");
        DataChannel channel;
        if (offerer == Offerer.PARLEY) {
            parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDRECV));
            preferOpusAndVp8(parley);
            channel = parley.createDataChannel("chat");
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s, await ctx.media());
                    """.formatted(js(offer))));
        } else {
            var offer = page.run("""
                    const pc = ctx.create();
                    const media = await ctx.media();
                    for (const track of media.getTracks()) pc.addTrack(track, media);
                    ctx.setupChannel(pc.createDataChannel('chat'));
                    return await ctx.offer();
                    """);
            var answer = parley.answer(offer, () -> {
                for (var transceiver : parley.pc.getTransceivers()) {
                    transceiver.sender().replaceTrack(transceiver.kind() == MediaKind.AUDIO ? audio : video);
                    transceiver.setDirection(TransceiverDirection.SENDRECV);
                }
                preferOpusAndVp8(parley);
            });
            page.run("await ctx.accept(%s);".formatted(js(answer)));
            channel = null;
        }
        parley.awaitConnected();
        var chat = channel != null ? channel : parley.awaitChannel("chat");
        try (var _ = Fixture.opus().loop(audio); var _ = Fixture.video("vp8.bin").loop(video)) {
            assertGreetingAndEcho(page, chat);
            assertAudioFrames(parley.awaitTrack(MediaKind.AUDIO), 25);
            assertKeyFrame(parley.awaitTrack(MediaKind.VIDEO), BrowserInterop::isVp8KeyFrame, "VP8");
            var report = page.awaitReport(values -> number(values, "video.framesDecoded") >= 10
                    && number(values, "audio.packetsReceived") >= 25
                    && number(values, "audio.totalSamplesReceived") > 0
                    && values.getOrDefault("dcReceived", "").equals("ping"), TIMEOUT);
            assertEquals("connected", report.get("connectionState"), "report: " + report);
            assertTrue(number(report, "video.keyFramesDecoded") >= 1, "report: " + report);
            assertEquals(320, number(report, "video.frameWidth"), "report: " + report);
            collect(failures, () -> BrowserChecks.assertNegotiated(browser(), page, parley, expected));
        }
        var received = BrowserChecks.browserCountersOnceParleyQuiet(page, parley);
        stopBrowserSenders(page);
        collect(failures, () -> BrowserChecks.assertQuiescedCounters(browser(), page, parley, received, tap));
        collect(failures, () -> BrowserChecks.assertSequences("Parley's streams", tap.packets()));
        throwAll(failures);
    }

    /// Stops every sender of the browser's connection, so only RTCP is left on the wire.
    private static void stopBrowserSenders(BrowserPage page) throws InterruptedException {
        page.run("for (const sender of ctx.pc.getSenders()) await sender.replaceTrack(null);");
    }

    /// One DTLS configuration of [#negotiation]: what Parley is restricted to and which side offers.
    ///
    /// @param name    the case's name, for the test report
    /// @param version the only DTLS version Parley offers
    /// @param profile the only SRTP protection profile Parley offers, or empty for its defaults
    /// @param suite   the only cipher suite Parley offers, or empty for its defaults
    /// @param group   the only key exchange group Parley offers, or empty for its defaults
    /// @param rsa     whether Parley presents an RSA certificate instead of its default ECDSA P-256 one
    /// @param offerer which side offers, so which side is the DTLS server
    record DtlsCase(String name, DtlsVersion version, Optional<SrtpProfile> profile, Optional<DtlsCipherSuite> suite,
                    Optional<DtlsNamedGroup> group, boolean rsa, Offerer offerer) {
        @Override
        public String toString() {
            return name;
        }
    }

    /// {@return every SRTP protection profile, every cipher suite of both versions (the ECDHE_RSA suites with an RSA
    /// certificate) and every group, each forced alone, the DTLS server alternating between the two sides}
    static Stream<DtlsCase> dtlsCases() {
        var cases = new java.util.ArrayList<DtlsCase>();
        var offerers = Offerer.values();
        for (var profile : SrtpProfile.values()) {
            cases.add(new DtlsCase("profile " + profile, DtlsVersion.DTLS_1_2, Optional.of(profile), Optional.empty(),
                    Optional.empty(), false, offerers[cases.size() % 2]));
        }
        for (var suite : DtlsCipherSuite.values()) {
            var version = suite.name().startsWith("TLS_ECDHE_") ? DtlsVersion.DTLS_1_2 : DtlsVersion.DTLS_1_3;
            cases.add(new DtlsCase("suite " + suite, version, Optional.empty(), Optional.of(suite), Optional.empty(),
                    suite.name().contains("_RSA_"), offerers[cases.size() % 2]));
        }
        // In DTLS 1.2 the client's supported groups also name the curves it accepts in the server's ECDSA
        // certificate (RFC 8422 section 5.1.1), so a Parley client restricted to another group than its peer's
        // P-256 certificate uses would be refused for a reason unrelated to the key exchange: Parley is the server. In DTLS 1.3 the group
        // is only the key share, so Parley is the client, whose key_share the browser must accept or retry
        for (var group : DtlsNamedGroup.values()) {
            cases.add(new DtlsCase("group " + group + " " + DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_2,
                    Optional.empty(), Optional.empty(), Optional.of(group), false, Offerer.PARLEY));
            cases.add(new DtlsCase("group " + group + " " + DtlsVersion.DTLS_1_3, DtlsVersion.DTLS_1_3,
                    Optional.empty(), Optional.empty(), Optional.of(group), false, Offerer.BROWSER));
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("dtlsCases")
    @Tag(DTLS_MATRIX)
    @DisplayName("negotiates each SRTP profile, cipher suite and group it is restricted to, as the browser reports")
    void negotiation(DtlsCase dtls, TestInfo info) throws Exception {
        var options = browser().forcesDtlsVersion()
                ? new Browser.LaunchOptions(Optional.of(dtls.version()), false, false) : Browser.LaunchOptions.DEFAULT;
        scenario(info, options, false, builder -> {
            builder.dtlsVersions(Set.of(dtls.version()));
            dtls.profile().ifPresent(profile -> builder.srtpProfiles(List.of(profile)));
            if (dtls.rsa()) {
                builder.certificates(List.of(DtlsCertificate.generateRsa()));
            }
            if (dtls.suite().isPresent() || dtls.group().isPresent()) {
                builder.dtlsConfigCustomizer(config -> {
                    var restricted = config;
                    if (dtls.suite().isPresent()) {
                        restricted = restricted.withCipherSuites(List.of(dtls.suite().get()));
                    }
                    if (dtls.group().isPresent()) {
                        restricted = restricted.withNamedGroups(List.of(dtls.group().get()));
                    }
                    return restricted;
                });
            }
            return builder;
        }, (page, parley) -> {
            BrowserChecks.plan("negotiated");
            var audio = LocalTrack.audio("parley-audio");
            if (dtls.offerer() == Offerer.PARLEY) {
                parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDRECV));
                parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus")));
                parley.accept(page.run("""
                        ctx.create();
                        return await ctx.answer(%s, await ctx.media({audio: true}));
                        """.formatted(js(parley.offer()))));
            } else {
                var offer = page.run("""
                        const pc = ctx.create();
                        const media = await ctx.media({audio: true});
                        for (const track of media.getTracks()) pc.addTrack(track, media);
                        return await ctx.offer();
                        """);
                var answer = parley.answer(offer, () -> {
                    for (var transceiver : parley.pc.getTransceivers()) {
                        transceiver.sender().replaceTrack(audio);
                        transceiver.setDirection(TransceiverDirection.SENDRECV);
                    }
                    parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus")));
                });
                page.run("await ctx.accept(%s);".formatted(js(answer)));
            }
            try {
                parley.awaitConnected();
            } catch (AssertionError failure) {
                // A browser that does not implement what Parley was restricted to refuses the handshake; only a row
                // of the differences list may excuse that
                var id = "negotiation." + dtls.name().replace(' ', '.');
                if (BrowserDifferences.row(browser(), id).isPresent()) {
                    BrowserDifferences.skip(browser(), id, "no connection: " + failure.getMessage());
                }
                throw failure;
            }
            try (var _ = Fixture.opus().loop(audio)) {
                assertAudioFrames(parley.awaitTrack(MediaKind.AUDIO), 25);
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                BrowserChecks.assertNegotiated(browser(), page, parley, new BrowserChecks.Expected(
                        Optional.of(dtls.version() == DtlsVersion.DTLS_1_3 ? "DTLS 1.3" : "DTLS 1.2"),
                        dtls.suite(), dtls.profile(), true));
            }
        });
    }

    @ParameterizedTest(name = "{0} offers")
    @EnumSource(Offerer.class)
    @Tag(DTLS_MATRIX)
    @DisplayName("negotiates DTLS 1.2 when restricted to it, with a browser that offers DTLS 1.2 and 1.3")
    void restrictedVersionAgainstBothVersions(Offerer offerer, TestInfo info) throws Exception {
        var tap = new WireTapStack();
        scenario(info, Browser.LaunchOptions.offeringBothDtlsVersions(), false,
                builder -> builder.dtlsVersions(Set.of(DtlsVersion.DTLS_1_2)).networkStack(tap), (page, parley) -> {
                    BrowserChecks.plan("versions on the wire", "negotiated");
                    var audio = LocalTrack.audio("parley-audio");
                    if (offerer == Offerer.PARLEY) {
                        parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDRECV));
                        parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus")));
                        parley.accept(page.run("""
                                ctx.create();
                                return await ctx.answer(%s, await ctx.media({audio: true}));
                                """.formatted(js(parley.offer()))));
                    } else {
                        var offer = page.run("""
                                const pc = ctx.create();
                                const media = await ctx.media({audio: true});
                                for (const track of media.getTracks()) pc.addTrack(track, media);
                                return await ctx.offer();
                                """);
                        var answer = parley.answer(offer, () -> {
                            for (var transceiver : parley.pc.getTransceivers()) {
                                transceiver.sender().replaceTrack(audio);
                                transceiver.setDirection(TransceiverDirection.SENDRECV);
                            }
                            parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus")));
                        });
                        page.run("await ctx.accept(%s);".formatted(js(answer)));
                    }
                    parley.awaitConnected();
                    try (var _ = Fixture.opus().loop(audio)) {
                        assertAudioFrames(parley.awaitTrack(MediaKind.AUDIO), 25);
                        awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                        var failures = new java.util.ArrayList<AssertionError>();
                        collect(failures, () -> BrowserChecks.assertRestrictedAgainstDtls13(tap));
                        collect(failures, () -> BrowserChecks.assertNegotiated(browser(), page, parley,
                                new BrowserChecks.Expected(Optional.of("DTLS 1.2"), Optional.empty(),
                                        Optional.empty(), true)));
                        throwAll(failures);
                    }
                });
    }

    @ParameterizedTest(name = "{0} offers")
    @EnumSource(Offerer.class)
    @DisplayName("refuses a browser whose description names another certificate fingerprint, with a fatal alert")
    void wrongFingerprint(Offerer offerer, TestInfo info) throws Exception {
        // DTLS 1.2 on both sides keeps Parley's alert in the clear, where the wire tap reads it
        var tap = new WireTapStack();
        scenario(info, new Browser.LaunchOptions(Optional.of(DtlsVersion.DTLS_1_2), false, false), false,
                builder -> builder.dtlsVersions(Set.of(DtlsVersion.DTLS_1_2)).networkStack(tap), (page, parley) -> {
                    BrowserChecks.plan("refused fingerprint");
                    var audio = LocalTrack.audio("parley-audio");
                    // Every state the browser's connection and DTLS transports pass through, from their start
                    var watch = """
                            ctx.seen = [];
                            ctx.pc.addEventListener('connectionstatechange', () => ctx.seen.push(ctx.pc.connectionState));
                            ctx.watchTransports = () => {
                              for (const t of ctx.pc.getSenders().concat(ctx.pc.getReceivers()).map(s => s.transport)) {
                                if (t && !t.watched) {
                                  t.watched = true;
                                  ctx.seen.push(t.state);
                                  t.addEventListener('statechange', () => ctx.seen.push(t.state));
                                }
                              }
                            };
                            """;
                    if (offerer == Offerer.PARLEY) {
                        parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDRECV));
                        parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus")));
                        var answer = page.run("""
                                ctx.create();
                                %s
                                const answer = await ctx.answer(%s, await ctx.media({audio: true}));
                                ctx.watchTransports();
                                return answer;
                                """.formatted(watch, js(parley.offer())));
                        parley.accept(BrowserChecks.wrongFingerprint(answer));
                    } else {
                        var offer = page.run("""
                                const pc = ctx.create();
                                %s
                                const media = await ctx.media({audio: true});
                                for (const track of media.getTracks()) pc.addTrack(track, media);
                                const offer = await ctx.offer();
                                ctx.watchTransports();
                                return offer;
                                """.formatted(watch));
                        var answer = parley.answer(BrowserChecks.wrongFingerprint(offer), () -> {
                            for (var transceiver : parley.pc.getTransceivers()) {
                                transceiver.sender().replaceTrack(audio);
                                transceiver.setDirection(TransceiverDirection.SENDRECV);
                            }
                            parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus")));
                        });
                        page.run("await ctx.accept(%s);".formatted(js(answer)));
                    }
                    try (var _ = Fixture.opus().loop(audio)) {
                        BrowserChecks.assertFingerprintRefused(page, tap);
                    }
                });
    }

    @Test
    @DisplayName("delivers every Opus and VP8 frame it is given to the browser's Encoded Transform unchanged, in order")
    void encodedFramesToBrowser(TestInfo info) throws Exception {
        var tap = new WireTapStack();
        scenario(info, Browser.LaunchOptions.DEFAULT, false, builder -> builder.networkStack(tap), (page, parley) -> {
            requireEncodedTransform(page);
            var opusWhat = "Opus to " + browser().name();
            var vp8What = "VP8 to " + browser().name();
            BrowserChecks.plan("frames " + opusWhat, "frames " + vp8What, "sent once " + opusWhat,
                    "sent once " + vp8What, "cost " + opusWhat, "cost " + vp8What, "counters");
            var audio = LocalTrack.audio("parley-audio");
            var video = LocalTrack.video("parley-video");
            parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDONLY));
            parley.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            preferOpusAndVp8(parley);
            parley.accept(page.run("""
                    ctx.recordFrames = true;
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(parley.offer()))));
            parley.awaitConnected();
            var opus = Fixture.opus();
            var vp8 = Fixture.video("vp8.bin");
            // The browser's own record is what is waited for, not its decoder: a frame it cannot decode must
            // still reach the content check
            try (var _ = opus.loop(audio); var _ = vp8.loop(video)) {
                page.poll("""
                        return (ctx.frameLog['in.video'] || []).length + ' '
                            + (ctx.frameLog['in.audio'] || []).length;
                        """, text -> {
                            var counts = text.split(" ");
                            return Integer.parseInt(counts[0]) >= 90 && Integer.parseInt(counts[1]) >= 150;
                        }, TIMEOUT, "90 video and 150 audio frames in its Encoded Transform's record");
            }
            var failures = new java.util.ArrayList<AssertionError>();
            countersOnceQuiet(page, parley, tap).ifPresent(failures::add);
            var answer = parley.pc.remoteDescription().map(JsepDescription::sdp).orElseThrow();
            var counters = BrowserPage.parseReport(page.run("return await ctx.counters();"));
            var packets = tap.packets();
            for (var stream : List.of(new Object[]{"audio", opusWhat, opus, "opus/48000", 150},
                    new Object[]{"video", vp8What, vp8, "VP8/90000", 90})) {
                var kind = (String) stream[0];
                var what = (String) stream[1];
                var fixture = (Fixture) stream[2];
                var inbound = browserStream(counters, "in", kind);
                var ssrc = Long.parseLong(inbound.get("ssrc"));
                var section = BrowserChecks.Section.of(answer, section(answer, inbound.getOrDefault("mid", "")),
                        (String) stream[3]);
                var frames = BrowserChecks.FrameEntry.parse(page.run("return ctx.frames('in." + kind + "');"));
                var resent = new java.util.HashMap<Long, Integer>();
                for (var packet : packets) {
                    if (packet.direction() == WireTapStack.Direction.SENT
                            && section.retransmission().contains(packet.payloadType())) {
                        resent.merge(packet.timestamp(), 1, Integer::sum);
                    }
                }
                var browserRetransmitted = inbound.containsKey("retransmittedPacketsReceived")
                        ? java.util.OptionalLong.of(number(inbound, "retransmittedPacketsReceived"))
                        : java.util.OptionalLong.empty();
                collect(failures, () -> BrowserChecks.assertFixtureFrames(browser(), what, fixture, frames,
                        number(inbound, "packetsLost"), (Integer) stream[4],
                        new BrowserChecks.Resent(resent, browserRetransmitted)));
                collect(failures, () -> BrowserChecks.assertSentOnce(what, packets, ssrc, section,
                        kind.equals("video")));
                collect(failures, () -> BrowserChecks.assertCost(what, frames, packets, ssrc, section, inbound));
            }
            throwAll(failures);
        });
    }

    @Test
    @DisplayName("receives every Opus and VP8 frame the browser's Encoded Transform saw it send, unchanged, in order")
    void encodedFramesFromBrowser(TestInfo info) throws Exception {
        var tap = new WireTapStack();
        scenario(info, Browser.LaunchOptions.DEFAULT, false, builder -> builder.networkStack(tap), (page, parley) -> {
            requireEncodedTransform(page);
            var opusWhat = "Opus from " + browser().name();
            var vp8What = "VP8 from " + browser().name();
            BrowserChecks.plan("frames " + opusWhat, "frames " + vp8What, "discards " + opusWhat, "counters");
            parley.pc.addTransceiver(MediaKind.AUDIO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            parley.pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            preferOpusAndVp8(parley);
            parley.accept(page.run("""
                    ctx.recordFrames = true;
                    const pc = ctx.create();
                    await pc.setRemoteDescription({type: 'offer', sdp: %s});
                    const media = await ctx.media();
                    for (const transceiver of pc.getTransceivers()) {
                      const kind = transceiver.receiver.track.kind;
                      ctx.recordSender(transceiver.sender, kind);
                      await transceiver.sender.replaceTrack(media.getTracks().find(t => t.kind === kind));
                      transceiver.direction = 'sendonly';
                    }
                    await pc.setLocalDescription(await pc.createAnswer());
                    await ctx.gathered();
                    return pc.localDescription.sdp;
                    """.formatted(js(parley.offer()))));
            parley.awaitConnected();
            try (var audio = new BrowserChecks.FrameRecorder(parley.awaitTrack(MediaKind.AUDIO));
                 var video = new BrowserChecks.FrameRecorder(parley.awaitTrack(MediaKind.VIDEO))) {
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                while ((audio.frames().size() < 150 || video.frames().size() < 90) && System.nanoTime() < deadline) {
                    Thread.sleep(100);
                }
                // Every frame the transform recorded went on to the packetizer before it stopped; half a second
                // later they are on the wire, and the senders lose their tracks so nothing else is sent
                page.run("ctx.stopRecordedSenders();");
                Thread.sleep(500);
                var browserCounters = BrowserPage.parseReport(page.run("return await ctx.counters();"));
                stopBrowserSenders(page);
                audio.awaitQuiet();
                video.awaitQuiet();
                var failures = new java.util.ArrayList<AssertionError>();
                var counters = countersOnceQuiet(page, parley, tap);
                var sentAudio = BrowserChecks.FrameEntry.parse(page.run("return ctx.frames('out.audio');"));
                // An audio frame may be missing only where the wire shows its packet arriving late, which no
                // playout needs to wait for, or not at all; a video frame never
                var audioSsrc = Long.parseLong(browserStream(browserCounters, "out", "audio").get("ssrc"));
                var packets = tap.packets();
                var late = BrowserChecks.lateTimestamps(packets, audioSsrc, 48000, frameDuration(sentAudio, 48000));
                var arrived = BrowserChecks.arrivedTimestamps(packets, audioSsrc);
                var discarded = parley.pc.getStats().all(InboundRtpStreamStats.class).stream()
                        .filter(stats -> stats.kind() == MediaKind.AUDIO)
                        .mapToLong(InboundRtpStreamStats::packetsDiscarded).sum();
                collect(failures, () -> BrowserChecks.assertSameFrames(browser(), opusWhat, sentAudio,
                        audio.frames(), 150, timestamp -> late.contains(timestamp) || !arrived.contains(timestamp)));
                collect(failures, () -> BrowserChecks.assertSameFrames(browser(), vp8What,
                        BrowserChecks.FrameEntry.parse(page.run("return ctx.frames('out.video');")),
                        video.frames(), 90, _ -> false));
                collect(failures, () -> BrowserChecks.assertDiscards(opusWhat, discarded, late.size()));
                counters.ifPresent(failures::add);
                throwAll(failures);
            }
        });
    }

    /// A check that throws [AssertionError].
    @FunctionalInterface
    private interface Check {
        void run() throws InterruptedException;
    }

    /// Runs `check` and adds its failure to `failures` instead of throwing it, so the checks after it run too.
    private static void collect(List<AssertionError> failures, Check check) throws InterruptedException {
        try {
            check.run();
        } catch (AssertionError failure) {
            failures.add(failure);
        }
    }

    /// Throws the first of `failures` with the others suppressed in it, if there is one.
    private static void throwAll(List<AssertionError> failures) {
        if (!failures.isEmpty()) {
            var first = failures.getFirst();
            failures.subList(1, failures.size()).forEach(first::addSuppressed);
            throw first;
        }
    }

    /// {@return the fields, without their prefix, of the browser's only `prefix` (`in` or `out`) RTP stream of
    /// `kind` in the page's `counters`, with its `ssrc`}
    static Map<String, String> browserStream(Map<String, String> counters, String prefix, String kind) {
        var ssrcs = counters.entrySet().stream()
                .filter(entry -> entry.getKey().startsWith(prefix + ".") && entry.getKey().endsWith(".kind")
                        && entry.getValue().equals(kind))
                .map(entry -> entry.getKey().substring(prefix.length() + 1, entry.getKey().length() - 5))
                .toList();
        if (ssrcs.size() != 1) {
            throw new AssertionError("the browser reports " + ssrcs.size() + " " + prefix + " streams of " + kind
                    + ": " + counters);
        }
        var key = prefix + "." + ssrcs.getFirst() + ".";
        var fields = new java.util.TreeMap<String, String>();
        counters.forEach((name, value) -> {
            if (name.startsWith(key)) {
                fields.put(name.substring(key.length()), value);
            }
        });
        fields.put("ssrc", ssrcs.getFirst());
        return fields;
    }

    /// {@return the duration of one frame of `frames`: the most frequent step between the RTP timestamps of
    /// consecutive frames, over `clockRate`}
    static Duration frameDuration(List<BrowserChecks.FrameEntry> frames, int clockRate) {
        var steps = new java.util.HashMap<Long, Integer>();
        for (var index = 1; index < frames.size(); index++) {
            var previous = frames.get(index - 1).timestamp();
            var next = frames.get(index).timestamp();
            if (previous.isPresent() && next.isPresent()) {
                var step = (next.getAsLong() - previous.getAsLong()) & 0xFFFFFFFFL;
                if (step > 0) {
                    steps.merge(step, 1, Integer::sum);
                }
            }
        }
        var step = steps.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey)
                .orElseThrow(() -> new AssertionError("no two frames with RTP timestamps: " + frames));
        return Duration.ofNanos(step * 1_000_000_000L / clockRate);
    }

    /// Runs [BrowserChecks#assertQuiescedCounters] and returns its failure instead of throwing it, so the frame
    /// checks that follow run as well and a counter mismatch cannot hide a content one; a skip still throws.
    private Optional<AssertionError> countersOnceQuiet(BrowserPage page, ParleyPeer parley, WireTapStack tap)
            throws InterruptedException {
        try {
            BrowserChecks.assertQuiescedCounters(browser(), page, parley, Map.of(), tap);
            return Optional.empty();
        } catch (AssertionError failure) {
            return Optional.of(failure);
        }
    }

    /// Skips the scenario through its difference row when the browser exposes no encoded frames.
    private void requireEncodedTransform(BrowserPage page) throws InterruptedException {
        var mode = page.run("return ctx.transformMode();");
        BrowserDifferences.require(browser(), "transform.encoded", !mode.equals("none"),
                "neither RTCRtpScriptTransform nor createEncodedStreams");
        System.out.println("[interop] " + browser().name() + " exposes encoded frames through " + mode);
    }

    @Test
    @DisplayName("runs a call between two connections of the page itself, the self-check that tells the source apart")
    void pageLocalPair(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, !browser().fakeDevices(), UnaryOperator.identity(),
                (page, parley) -> {
            var report = BrowserPage.parseReport(page.run("return await ctx.selfCheck();", Duration.ofSeconds(30)));
            assertEquals("connected", report.get("connectionState"), "the page's own call: " + report);
            assertTrue(number(report, "video.framesDecoded") >= 10, "the page's own call decoded too little video: "
                    + report);
            assertTrue(number(report, "audio.totalSamplesReceived") > 0, "the page's own call played no audio: "
                    + report);
        });
    }

    @ParameterizedTest
    @EnumSource(VideoFormat.class)
    @DisplayName("sends and receives H.264 in both packetization modes, VP9, and AV1 with the dependency descriptor")
    void videoFormats(VideoFormat format, TestInfo info, TestReporter reporter) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var mime = js(format.mimeType.toLowerCase(Locale.ROOT));
            var support = page.run("""
                    const has = list => list.codecs.some(c => c.mimeType.toLowerCase() === %s);
                    return (has(RTCRtpReceiver.getCapabilities('video')) ? 'decode' : '')
                        + ',' + (has(RTCRtpSender.getCapabilities('video')) ? 'encode' : '');
                    """.formatted(mime));
            InteropRequirement.require(support.startsWith("decode"),
                    browser().name() + " cannot decode " + format.mimeType);
            InteropRequirement.require(!format.mimeType.equals("video/H264") || browser().hasH264(),
                    browser().name() + " has no H.264 encoder here (see Browser.Firefox)");
            var video = LocalTrack.video("parley-video");
            parley.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.preferCodecs(MediaKind.VIDEO, List.of(format::matches, ParleyPeer.mime("video/rtx")));
            var offer = parley.offer();
            var answer = page.run("""
                    const pc = ctx.create();
                    await pc.setRemoteDescription({type: 'offer', sdp: %s});
                    const media = await ctx.media({video: {width: 320, height: 240}});
                    const transceiver = pc.getTransceivers()[0];
                    await transceiver.sender.replaceTrack(media.getVideoTracks()[0]);
                    transceiver.direction = 'sendrecv';
                    if (%s && transceiver.setHeaderExtensionsToNegotiate) {
                      const extensions = transceiver.getHeaderExtensionsToNegotiate();
                      for (const extension of extensions) {
                        if (extension.uri.endsWith('dependency-descriptor-rtp-header-extension')) {
                          extension.direction = 'sendrecv';
                        }
                      }
                      transceiver.setHeaderExtensionsToNegotiate(extensions);
                    }
                    await pc.setLocalDescription(await pc.createAnswer());
                    await ctx.gathered();
                    return pc.localDescription.sdp;
                    """.formatted(js(offer), format == VideoFormat.AV1));
            parley.accept(answer);
            if (format == VideoFormat.AV1) {
                assertTrue(answer.contains("dependency-descriptor-rtp-header-extension"),
                        "the dependency descriptor was not negotiated:\n" + answer);
            }
            parley.awaitConnected();
            try (var _ = Fixture.video(format.fixture).loop(video)) {
                var decoded = page.poll("""
                        const stats = await ctx.inbound('video');
                        return stats.map(s => s.mimeType + ' ' + (s.framesDecoded || 0) + ' '
                            + (s.keyFramesDecoded || 0) + ' ' + (s.frameWidth || 0)).join(';');
                        """, text -> {
                    var parts = text.split(" ");
                    return parts.length == 4 && parts[0].equalsIgnoreCase(format.mimeType)
                            && Long.parseLong(parts[1]) >= 10 && Long.parseLong(parts[2]) >= 1;
                }, TIMEOUT, "10 decoded " + format.mimeType + " frames");
                assertTrue(decoded.endsWith(" 320"), "decoded frames: " + decoded);
                if (support.endsWith("encode")) {
                    assertKeyFrame(parley.awaitTrack(MediaKind.VIDEO), format::isDecodableKeyFrame, format.name());
                } else {
                    report(reporter, browser().name() + " cannot encode " + format.mimeType,
                            "only Parley to browser checked");
                }
            }
        });
    }

    @Test
    @DisplayName("receives the browser's three simulcast layers, each with its rid")
    void simulcastFromBrowser(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false,
                builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS),
                (page, parley) -> {
                    var offer = page.run("""
                            const pc = ctx.create();
                            const media = await ctx.media({video: {width: 960, height: 540}});
                            pc.addTransceiver(media.getVideoTracks()[0], {direction: 'sendonly', sendEncodings: [
                              {rid: 'q', scaleResolutionDownBy: 4, maxBitrate: 100000},
                              {rid: 'h', scaleResolutionDownBy: 2, maxBitrate: 300000},
                              {rid: 'f', maxBitrate: 700000}]});
                            return await ctx.offer();
                            """);
                    var answer = parley.answer(offer, () -> parley.preferCodecs(MediaKind.VIDEO,
                            List.of(ParleyPeer.mime("video/VP8"), ParleyPeer.mime("video/rtx"))));
                    page.run("await ctx.accept(%s);".formatted(js(answer)));
                    parley.awaitConnected();
                    var track = parley.awaitTrack(MediaKind.VIDEO);
                    var perRid = new HashMap<String, Integer>();
                    var deadline = System.nanoTime() + TIMEOUT.toNanos();
                    try (var packets = track.packets()) {
                        while (perRid.values().stream().filter(count -> count >= 20).count() < 3
                                && System.nanoTime() < deadline) {
                            packets.next(Duration.ofMillis(500))
                                    .ifPresent(packet -> perRid.merge(packet.rid().orElse("?"), 1, Integer::sum));
                        }
                    }
                    var layers = perRid.entrySet().stream().filter(entry -> entry.getValue() >= 20)
                            .map(Map.Entry::getKey).collect(Collectors.toSet());
                    if (!layers.equals(Set.of("q", "h", "f"))) {
                        throw new AssertionError("packets per rid: " + perRid + "; the browser's layers: "
                                + page.run("""
                                const all = await ctx.stats();
                                const pair = all.find(s => s.type === 'candidate-pair' && s.nominated);
                                return all.filter(s => s.type === 'outbound-rtp').map(s => s.rid + ' active '
                                    + s.active + ' ' + (s.frameWidth || 0) + 'x' + (s.frameHeight || 0) + ' target '
                                    + s.targetBitrate + ' limited by ' + s.qualityLimitationReason + ' sent '
                                    + s.packetsSent).join('; ') + '; available outgoing '
                                    + (pair ? pair.availableOutgoingBitrate : 'unknown');
                                """));
                    }
                });
    }

    @Test
    @DisplayName("learns the simulcast layers the browser declares in its video layers allocation")
    void layersAllocationFromBrowser(TestInfo info, TestReporter reporter) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false,
                builder -> builder.remoteTrackMode(RemoteTrackMode.RAW_PACKETS),
                (page, parley) -> {
                    // A browser offers the extension only when the application turns it on
                    var offer = page.run("""
                            const pc = ctx.create();
                            const media = await ctx.media({video: {width: 960, height: 540}});
                            const transceiver = pc.addTransceiver(media.getVideoTracks()[0], {direction: 'sendonly',
                              sendEncodings: [
                                {rid: 'q', scaleResolutionDownBy: 4, maxBitrate: 100000},
                                {rid: 'h', scaleResolutionDownBy: 2, maxBitrate: 300000},
                                {rid: 'f', maxBitrate: 700000}]});
                            if (transceiver.setHeaderExtensionsToNegotiate) {
                              const extensions = transceiver.getHeaderExtensionsToNegotiate();
                              for (const extension of extensions) {
                                if (extension.uri.endsWith('video-layers-allocation00')) {
                                  extension.direction = 'sendrecv';
                                }
                              }
                              transceiver.setHeaderExtensionsToNegotiate(extensions);
                            }
                            return await ctx.offer();
                            """);
                    BrowserDifferences.require(browser(), "header.video-layers-allocation.offer",
                            offer.contains("video-layers-allocation00"),
                            browser().name() + " does not offer the video layers allocation");
                    var answer = parley.answer(offer, () -> parley.preferCodecs(MediaKind.VIDEO,
                            List.of(ParleyPeer.mime("video/VP8"), ParleyPeer.mime("video/rtx"))));
                    assertTrue(answer.contains("video-layers-allocation00"), "Parley's answer left it out");
                    page.run("await ctx.accept(%s);".formatted(js(answer)));
                    parley.awaitConnected();
                    var track = parley.awaitTrack(MediaKind.VIDEO);
                    var receiver = parley.pc.getTransceivers().stream()
                            .filter(transceiver -> transceiver.receiver().track() == track).findFirst()
                            .orElseThrow().receiver();
                    com.github.auties00.parley.rtp.extension.VideoLayersAllocation allocation = null;
                    var deadline = System.nanoTime() + TIMEOUT.toNanos();
                    try (var packets = track.packets()) {
                        while (System.nanoTime() < deadline) {
                            packets.next(Duration.ofMillis(200));
                            allocation = receiver.videoLayersAllocation().orElse(null);
                            if (allocation != null && allocation.activeLayers().size() >= 2
                                    && allocation.activeLayers().getFirst().resolution().isPresent()) {
                                break;
                            }
                        }
                    }
                    report(reporter, browser().name() + " declares", String.valueOf(allocation));
                    assertTrue(allocation != null, "no video layers allocation from " + browser().name());
                    var declared = allocation;
                    assertTrue(declared.activeLayers().size() >= 2, declared.toString());
                    for (var layer : declared.activeLayers()) {
                        assertTrue(layer.rtpStreamIndex() <= 2 && !layer.targetBitratesKbps().isEmpty(),
                                declared.toString());
                        layer.resolution().ifPresent(size -> assertTrue(size.width() <= 960
                                && size.height() <= 540, declared.toString()));
                    }
                });
    }

    @Test
    @DisplayName("sends three simulcast layers to the browser, which decodes the one it accepts")
    void simulcastToBrowser(TestInfo info, TestReporter reporter) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var video = LocalTrack.video("parley-video");
            var transceiver = parley.pc.addTransceiver(video, TransceiverInit.builder()
                    .direction(TransceiverDirection.SENDONLY)
                    .sendEncodings(List.of(Encoding.ofRid("h"), Encoding.ofRid("m").withScaleResolutionDownBy(2),
                            Encoding.ofRid("l").withScaleResolutionDownBy(4)))
                    .build());
            parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"), ParleyPeer.mime("video/rtx")));
            var offer = parley.offer();
            var answer = page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer)));
            parley.accept(answer);
            var simulcast = answer.lines().filter(line -> line.startsWith("a=simulcast") || line.startsWith("a=rid"))
                    .collect(Collectors.joining(" | "));
            report(reporter, browser().name() + " answers simulcast with", simulcast.isEmpty() ? "none" : simulcast);
            parley.awaitConnected();
            // The application writes each layer the sender still has: all three when the browser accepted
            // simulcast, else the first encoding alone, which JSEP keeps sending
            var encodings = transceiver.sender().getParameters().encodings();
            report(reporter, "Parley's encodings after the answer", encodings.toString());
            if (simulcast.isEmpty()) {
                assertEquals(1, encodings.size(), "encodings left after the browser rejected simulcast");
            }
            var rids = encodings.stream().flatMap(encoding -> encoding.rid().stream()).toList();
            try (var _ = Fixture.video("vp8.bin").loop(video, rids)) {
                page.awaitReport(values -> number(values, "video.framesDecoded") >= 10, TIMEOUT);
            }
        });
    }

    @Test
    @DisplayName("connects through the test TURN server with the browser restricted to relayed candidates")
    void turnRelay(TestInfo info) throws Exception {
        try (var turn = TestTurnServer.start()) {
            var host = UdpForwarder.hostAddress();
            InteropRequirement.require(host.isPresent(),
                    "no non-loopback IPv4 address for the browser to reach the TURN server");
            try (var forwarder = UdpForwarder.start(host.get(), turn.udpAddress())) {
                scenario(info, new Browser.LaunchOptions(Optional.empty(), true, false), false,
                        builder -> builder.loopbackCandidates(true),
                        (page, parley) -> {
                    var channel = parley.createDataChannel("chat");
                    var offer = parley.offer();
                    var answer = page.run("""
                            ctx.create({iceTransportPolicy: 'relay', iceServers: [
                              {urls: %s, username: %s, credential: %s}]});
                            return await ctx.answer(%s);
                            """.formatted(js("turn:" + forwarder.address().getAddress().getHostAddress() + ":"
                                    + forwarder.address().getPort() + "?transport=udp"),
                            js(TestTurnServer.USERNAME), js(TestTurnServer.PASSWORD), js(offer)));
                    var candidates = answer.lines().filter(line -> line.startsWith("a=candidate")).toList();
                    assertTrue(!candidates.isEmpty()
                                    && candidates.stream().allMatch(line -> line.contains(" typ relay")),
                            "the browser's candidates " + candidates + "; the TURN server saw " + turn.challenges()
                                    + " challenges and " + turn.allocations() + " allocations through " + forwarder
                                    + "; "
                                    + page.diagnostics());
                    parley.accept(answer);
                    parley.awaitConnected();
                    assertGreetingAndEcho(page, channel);
                    // A browser's stats can trail the connection it already carries data over, so the pair is
                    // polled for
                    var pair = page.poll("""
                            const pair = await ctx.selectedPair();
                            return pair && pair.local ? pair.local.candidateType : '';
                            """, text -> !text.isEmpty(), TIMEOUT, "the browser's selected pair");
                    assertEquals("relay", pair, "the browser's selected local candidate");
                    assertEquals(IceCandidateType.RELAY, parley.selectedCandidates().get(1)
                            .candidateType(), "Parley's selected remote candidate");
                    assertTrue(turn.allocations() >= 1, "allocations: " + turn.allocations());
                });
            }
        }
    }

    @Test
    @DisplayName("connects over ICE-TCP when only TCP candidates are exchanged")
    void iceTcp(TestInfo info) throws Exception {
        var tcp = new TcpTraceStack();
        scenario(info, Browser.LaunchOptions.DEFAULT, false, builder -> builder.tcpCandidates(true).networkStack(tcp),
                (page, parley) -> {
            var channel = parley.createDataChannel("chat");
            var offer = onlyTcpCandidates(parley.offer());
            assertTrue(offer.contains(" tcptype passive"), "Parley offered no passive TCP candidate:\n" + offer);
            var answer = page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer)));
            parley.accept(onlyTcpCandidates(answer));
            try {
                parley.awaitConnected();
            } catch (AssertionError failure) {
                throw new AssertionError("no connection over ICE-TCP; Parley's passive TCP connections: "
                        + tcp.trace(), failure);
            }
            assertGreetingAndEcho(page, channel);
            var local = parley.selectedCandidates().getFirst();
            assertEquals(IceProtocol.TCP, local.protocol(), "Parley's selected local candidate");
            // A browser's stats can trail the connection it already carries data over, so the pair is polled for
            var browserProtocol = page.run("""
                    for (let attempt = 0; attempt < 50; attempt++) {
                      const pair = await ctx.selectedPair();
                      if (pair && pair.local) return pair.local.protocol;
                      await new Promise(resolve => setTimeout(resolve, 100));
                    }
                    return 'none';
                    """);
            assertEquals("tcp", browserProtocol, "the browser's selected local candidate");
        });
    }

    @Test
    @DisplayName("follows an ICE restart the browser offers, keeping the data channel")
    void iceRestartByBrowser(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var offer = page.run("""
                    const pc = ctx.create();
                    ctx.setupChannel(pc.createDataChannel('chat'));
                    return await ctx.offer();
                    """);
            page.run("await ctx.accept(%s);".formatted(js(parley.answer(offer, () -> {
            }))));
            parley.awaitConnected();
            var channel = parley.awaitChannel("chat");
            assertGreetingAndEcho(page, channel);
            var before = parley.transport().iceLocalUsernameFragment().orElseThrow();
            var restart = page.run("""
                    ctx.pc.restartIce();
                    return await ctx.offer();
                    """);
            assertNotEquals(ufrag(offer), ufrag(restart), "the browser's offer did not restart ICE");
            page.run("await ctx.accept(%s);".formatted(js(parley.answer(restart, () -> {
            }))));
            page.poll("""
                    const pair = await ctx.selectedPair();
                    return (pair ? pair.local.usernameFragment : '') + ' ' + ctx.pc.iceConnectionState;
                    """, text -> text.startsWith(ufrag(restart).substring("a=ice-ufrag:".length()) + " ")
                    && (text.endsWith(" connected") || text.endsWith(" completed")), TIMEOUT,
                    "a selected pair with the new credentials");
            assertNotEquals(before, parley.transport().iceLocalUsernameFragment().orElseThrow(),
                    "Parley kept its ICE credentials");
            channel.send("after restart");
            assertEquals(new DataChannelMessage.Text("echo:after restart"),
                    channel.receive(TIMEOUT).orElseThrow(() -> new AssertionError("no echo after the restart")));
        });
    }

    @Test
    @DisplayName("restarts DTLS when the browser comes back with a new certificate and ICE credentials")
    void dtlsRestartByBrowser(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var offer = page.run("""
                    const pc = ctx.create();
                    ctx.setupChannel(pc.createDataChannel('chat'));
                    return await ctx.offer();
                    """);
            page.run("await ctx.accept(%s);".formatted(js(parley.answer(offer, () -> {
            }))));
            parley.awaitConnected();
            assertGreetingAndEcho(page, parley.awaitChannel("chat"));
            var certificate = parley.transport().remoteCertificateId().orElseThrow();
            // A browser cannot change the certificate of a connection, so a second connection stands in for it:
            // its offer keeps the first one's session id, which makes it a re-offer whose fingerprint changed
            var replacement = page.run("""
                    ctx.previous = ctx.pc;
                    const pc = ctx.create();
                    ctx.setupChannel(pc.createDataChannel('chat-restarted'));
                    return await ctx.offer(pc);
                    """);
            assertNotEquals(fingerprint(offer), fingerprint(replacement), "the new connection kept the certificate");
            var answer = parley.answer(asReoffer(offer, replacement), () -> {
            });
            page.run("await ctx.accept(%s);".formatted(js(answer)));
            var restarted = parley.awaitChannel("chat-restarted");
            assertGreetingAndEcho(page, restarted);
            assertNotEquals(certificate, parley.transport().remoteCertificateId().orElseThrow(),
                    "Parley still names the old certificate");
            page.run("ctx.previous.close();");
        });
    }

    @Test
    @DisplayName("delivers every message on unordered and unreliable data channels opened by either side")
    void unorderedAndUnreliableChannels(TestInfo info) throws Exception {
        var count = 100;
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            BrowserChecks.plan("counters");
            var unordered = parley.createDataChannel("unordered", DataChannelInit.reliable().withOrdered(false));
            var lossy = parley.createDataChannel("lossy", DataChannelInit.reliable().withOrdered(false)
                    .withMaxRetransmits(0));
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer))));
            parley.awaitConnected();
            assertTrue(unordered.awaitOpen(TIMEOUT) && lossy.awaitOpen(TIMEOUT), "the channels did not open");
            var properties = page.poll("""
                    const describe = label => {
                      const channel = ctx.channels[label];
                      return channel ? label + ':' + channel.readyState + ':' + channel.ordered + ':'
                          + channel.maxRetransmits : label + ':missing';
                    };
                    return describe('unordered') + ' ' + describe('lossy');
                    """, text -> !text.contains("missing") && !text.contains("connecting"), TIMEOUT,
                    "both channels open");
            assertEquals("unordered:open:false:null lossy:open:false:0", properties);
            for (var channel : List.of(unordered, lossy)) {
                for (var index = 0; index < count; index++) {
                    channel.send(channel.label() + " " + index);
                }
            }
            for (var channel : List.of(unordered, lossy)) {
                var expected = IntStream.range(0, count).mapToObj(index -> "echo:" + channel.label() + " " + index)
                        .collect(Collectors.toSet());
                assertEquals(expected, receiveTexts(channel, count), "echoes on " + channel.label());
            }
            page.run("""
                    for (const [label, init] of [['browser-unordered', {ordered: false}],
                                                 ['browser-lossy', {ordered: false, maxRetransmits: 0}]]) {
                      const channel = ctx.setupChannel(ctx.pc.createDataChannel(label, init));
                      ctx.afterOpen(channel).then(() => {
                        for (let i = 0; i < %d; i++) channel.send(label + ' ' + i);
                      });
                    }
                    """.formatted(count));
            var browserUnordered = parley.awaitChannel("browser-unordered");
            var browserLossy = parley.awaitChannel("browser-lossy");
            assertEquals(false, browserUnordered.ordered());
            assertTrue(browserUnordered.maxRetransmits().isEmpty(), "maxRetransmits " + browserUnordered);
            assertEquals(false, browserLossy.ordered());
            assertEquals(0, browserLossy.maxRetransmits().orElse(-1));
            for (var channel : List.of(browserUnordered, browserLossy)) {
                var expected = IntStream.range(0, count).mapToObj(index -> channel.label() + " " + index)
                        .collect(Collectors.toSet());
                assertEquals(expected, receiveTexts(channel, count), "messages on " + channel.label());
            }
            // Without media, the channels' counters are judged on their own
            BrowserChecks.assertQuiescedCounters(browser(), page, parley);
        });
    }

    @Test
    @DisplayName("exchanges 256 KiB data channel messages in both directions")
    void largeMessages(TestInfo info) throws Exception {
        var size = 256 * 1024;
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            // The greeting proves the browser's side of the channel is open; see greet in peer.html
            var channel = parley.createDataChannel("chat-bulk");
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer))));
            parley.awaitConnected();
            assertGreetingAndEcho(page, channel);
            var payload = new byte[size];
            for (var index = 0; index < size; index++) {
                payload[index] = (byte) (index * 31 + 7);
            }
            channel.send(ByteBuffer.wrap(payload));
            var digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload));
            assertEquals(new DataChannelMessage.Text("sha256:" + size + ":" + digest),
                    channel.receive(TIMEOUT).orElseThrow(() -> new AssertionError("no digest from the browser")));
            page.run("""
                    const data = new Uint8Array(%d);
                    for (let i = 0; i < data.length; i++) data[i] = (i * 31 + 7) & 255;
                    ctx.channels['chat-bulk'].send(data);
                    """.formatted(size));
            var received = channel.receive(TIMEOUT).orElseThrow(() -> new AssertionError("no message"));
            if (!(received instanceof DataChannelMessage.Binary(var bytes))) {
                throw new AssertionError("expected a binary message, got " + received);
            }
            assertEquals(ByteBuffer.wrap(payload), bytes, "the browser's 256 KiB message");
        });
    }

    @Test
    @DisplayName("keeps media flowing whether or not the browser echoes the offered a=cryptex")
    void cryptex(TestInfo info, TestReporter reporter) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var audio = LocalTrack.audio("parley-audio");
            var video = LocalTrack.video("parley-video");
            parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDRECV));
            preferOpusAndVp8(parley);
            var offer = parley.offer();
            assertTrue(offer.contains("a=cryptex"), "Parley did not offer cryptex");
            var answer = page.run("""
                    ctx.create();
                    return await ctx.answer(%s, await ctx.media());
                    """.formatted(js(offer)));
            parley.accept(answer);
            report(reporter, browser().name() + " echoes a=cryptex", Boolean.toString(answer.contains("a=cryptex")));
            parley.awaitConnected();
            try (var _ = Fixture.opus().loop(audio); var _ = Fixture.video("vp8.bin").loop(video)) {
                assertAudioFrames(parley.awaitTrack(MediaKind.AUDIO), 25);
                page.awaitReport(values -> number(values, "video.framesDecoded") >= 10
                        && number(values, "audio.packetsReceived") >= 25, TIMEOUT);
            }
        });
    }

    @Test
    @DisplayName("sends DTMF as RFC 4733 events the browser counts on its audio stream")
    void dtmf(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var sender = parley.pc.addTrack(LocalTrack.audio("parley-audio"), List.of());
            parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus"),
                    ParleyPeer.mime("audio/telephone-event")));
            var offer = parley.offer();
            var answer = page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer)));
            assertTrue(answer.contains("telephone-event"), "the browser did not accept telephone-event:\n" + answer);
            parley.accept(answer);
            parley.awaitConnected();
            var dtmf = sender.dtmf().orElseThrow();
            var deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (!dtmf.canInsertDtmf() && System.nanoTime() < deadline) {
                Thread.sleep(50);
            }
            assertTrue(dtmf.canInsertDtmf(), "DTMF cannot be inserted");
            var before = page.run("""
                    const stats = await ctx.inbound('audio');
                    return String(stats.reduce((sum, s) => sum + (s.packetsReceived || 0), 0));
                    """);
            assertEquals("0", before, "audio packets before any tone, with no audio written");
            dtmf.insertDtmf("1234", Duration.ofMillis(100), Duration.ofMillis(70));
            page.poll("""
                    const stats = await ctx.inbound('audio');
                    return String(stats.reduce((sum, s) => sum + (s.packetsReceived || 0), 0));
                    """, text -> Long.parseLong(text) >= 20, TIMEOUT, "20 telephone-event packets");
        });
    }

    @Test
    @DisplayName("connects to a browser that hides its host candidates behind mDNS names")
    void mdnsHostCandidates(TestInfo info, TestReporter reporter) throws Exception {
        // The page asks for no camera or microphone, so the browser keeps its default: every host candidate it
        // signals is a <uuid>.local name its own responder answers for (draft-ietf-mmusic-mdns-ice-candidates).
        // Registering the names can take longer than the five seconds an offer usually waits on a loaded host, which
        // left the offer without host candidates
        scenario(info, new Browser.LaunchOptions(Optional.empty(), false, true), false, UnaryOperator.identity(),
                (page, parley) -> {
            var offer = page.run("""
                    const pc = ctx.create();
                    ctx.setupChannel(pc.createDataChannel('chat'));
                    return await ctx.offer(pc, 20000);
                    """);
            var hosts = offer.lines().filter(line -> line.startsWith("a=candidate:") && line.contains(" typ host"))
                    .toList();
            assertTrue(!hosts.isEmpty() && hosts.stream().allMatch(line -> line.contains(".local ")),
                    browser().name() + " offered host candidates that are not mDNS names: " + hosts);
            page.run("await ctx.accept(%s);".formatted(js(parley.answer(offer, () -> {
            }))));
            parley.awaitConnected();
            assertGreetingAndEcho(page, parley.awaitChannel("chat"));
            // Parley learns the browser's address from its mDNS name, when the multicast query is answered, or from
            // the browser's checks as a peer-reflexive candidate, when it is not (or not before the checks arrive);
            // either way the connection must come up
            var remote = parley.selectedCandidates().get(1);
            assertTrue(remote.candidateType() == IceCandidateType.PEER_REFLEXIVE
                            || remote.candidateType() == IceCandidateType.HOST,
                    "Parley's selected remote candidate: " + remote);
            report(reporter, "selected remote candidate", remote.candidateType().value());
            // A resolved name is a remote host candidate; the browser signalled no other kind of host candidate
            var deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            var resolved = false;
            while (!resolved && System.nanoTime() < deadline) {
                resolved = parley.pc.getStats().all(IceCandidateStats.class).stream().anyMatch(candidate ->
                        candidate.remote() && candidate.candidateType() == IceCandidateType.HOST);
                Thread.sleep(50);
            }
            report(reporter, "mDNS host candidate resolved", Boolean.toString(resolved));
            if (!resolved) {
                // Where this host carries multicast DNS, Parley must resolve the name; where it does not, as on some
                // CI runners, the browser's checks are the only way to its address
                assertTrue(!multicastLoops(), "the multicast DNS group carries datagrams on this host, but Parley"
                        + " resolved none of " + browser().name() + "'s mDNS names");
            }
        });
    }

    @Test
    @DisplayName("is reached by a browser that resolves Parley's own mDNS host candidates")
    void parleyMdnsHostCandidates(TestInfo info, TestReporter reporter) throws Exception {
        // Parley hides its host candidates and gathers nothing else (no STUN server), so the browser reaches it only
        // through its own resolution of Parley's names, or through Parley's checks as a peer-reflexive candidate. The
        // browser keeps its default of hiding its own candidates too, as for any page
        scenario(info, new Browser.LaunchOptions(Optional.empty(), false, true), false,
                builder -> builder.hostCandidatePolicy(com.github.auties00.parley.ice.HostCandidatePolicy.MDNS),
                (page, parley) -> {
            var channel = parley.createDataChannel("chat");
            var offer = parley.offer();
            var hosts = offer.lines().filter(line -> line.startsWith("a=candidate:") && line.contains(" typ host"))
                    .toList();
            assertTrue(!hosts.isEmpty() && hosts.stream().allMatch(line -> line.contains(".local ")),
                    "Parley offered host candidates that are not mDNS names: " + hosts);
            // the candidates are trickled, as a signaling server relays them: Firefox resolves the names of trickled
            // candidates, not those of the description itself
            var trickled = offer.lines().filter(line -> !line.startsWith("a=candidate:") && !line.startsWith("a=end-of-candidates"))
                    .collect(Collectors.joining("\r\n", "", "\r\n"));
            parley.accept(page.run("""
                    ctx.create();
                    const answer = await ctx.answer(%s);
                    for (const line of %s) await ctx.pc.addIceCandidate({candidate: line, sdpMid: '0'});
                    await ctx.pc.addIceCandidate({candidate: '', sdpMid: '0'});
                    // addIceCandidate returns before the name resolves; Parley's checks start once it has the answer,
                    // and one that arrives first makes a peer-reflexive candidate the resolved one then merges into
                    const until = Date.now() + 3000;
                    while (Date.now() < until) {
                        const stats = await ctx.pc.getStats();
                        if ([...stats.values()].filter(s => s.type === 'remote-candidate' && s.candidateType === 'host')
                                .length >= %d) break;
                        await new Promise(resolve => setTimeout(resolve, 20));
                    }
                    return answer;
                    """.formatted(js(trickled), hosts.stream().map(line -> js(line.substring(2)))
                    .collect(Collectors.joining(",", "[", "]")), hosts.size())));
            parley.awaitConnected();
            assertGreetingAndEcho(page, channel);
            // The page waited for the browser to resolve the names before Parley's first check could reach it, so where
            // this host carries multicast DNS its selected remote candidate is a resolved host candidate
            var remoteType = page.poll("""
                    const pair = await ctx.selectedPair();
                    return pair && pair.remote ? pair.remote.candidateType : '';
                    """, text -> !text.isEmpty(), TIMEOUT, "the browser's selected pair");
            report(reporter, "browser's selected remote candidate", remoteType);
            var remotes = page.run("""
                    return JSON.stringify((await ctx.stats()).filter(s => s.type === 'remote-candidate')
                        .map(s => [s.candidateType, s.address, s.port]));
                    """);
            if (multicastLoops()) {
                assertEquals("host", remoteType, browser().name() + " did not resolve Parley's mDNS name: " + remotes);
            } else {
                assertTrue(remoteType.equals("host") || remoteType.equals("prflx"), remoteType);
            }
        });
    }

    @Test
    @DisplayName("follows an ICE restart whose candidates never arrive, learning the address from the checks")
    void iceRestartWithoutCandidates(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var offer = page.run("""
                    const pc = ctx.create();
                    ctx.setupChannel(pc.createDataChannel('chat'));
                    return await ctx.offer();
                    """);
            page.run("await ctx.accept(%s);".formatted(js(parley.answer(offer, () -> {
            }))));
            parley.awaitConnected();
            var channel = parley.awaitChannel("chat");
            assertGreetingAndEcho(page, channel);
            // The browser's new candidates never reach Parley, as when a trickling browser's candidates are late or
            // lost, so Parley learns the new address as a peer-reflexive candidate from the browser's checks (RFC
            // 8445 section 7.3.1.3)
            var restart = page.run("""
                    ctx.pc.restartIce();
                    return await ctx.offer();
                    """);
            var withoutCandidates = restart.lines().filter(line -> !line.startsWith("a=candidate:"))
                    .collect(Collectors.joining("\r\n", "", "\r\n"));
            page.run("await ctx.accept(%s);".formatted(js(parley.answer(withoutCandidates, () -> {
            }))));
            page.poll("""
                    const pair = await ctx.selectedPair();
                    return (pair ? pair.local.usernameFragment : '') + ' ' + ctx.pc.iceConnectionState;
                    """, text -> text.startsWith(ufrag(restart).substring("a=ice-ufrag:".length()) + " ")
                    && (text.endsWith(" connected") || text.endsWith(" completed")), TIMEOUT,
                    "a selected pair with the new credentials");
            channel.send("after restart");
            assertEquals(new DataChannelMessage.Text("echo:after restart"),
                    channel.receive(TIMEOUT).orElseThrow(() -> new AssertionError("no echo after the restart")));
            var remote = parley.selectedCandidates().get(1);
            assertEquals(IceCandidateType.PEER_REFLEXIVE, remote.candidateType(),
                    "Parley's selected remote candidate after the restart");
        });
    }

    @Test
    @DisplayName("recovers the browser's video packets lost on the way in with NACK and RTX")
    void retransmissionUnderLoss(TestInfo info) throws Exception {
        var lossy = new LossyStack(LossyStack.Direction.RECEIVE, 10, 300);
        scenario(info, Browser.LaunchOptions.DEFAULT, false, builder -> builder.networkStack(lossy),
                (page, parley) -> {
                    parley.pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
                    parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"),
                            ParleyPeer.mime("video/rtx")));
                    var offer = parley.offer();
                    parley.accept(page.run("""
                            ctx.create();
                            return await ctx.answer(%s, await ctx.media({video: {width: 640, height: 480}}));
                            """.formatted(js(offer))));
                    parley.awaitConnected();
                    var track = parley.awaitTrack(MediaKind.VIDEO);
                    var frames = 0;
                    var keyFrames = 0;
                    var deadline = System.nanoTime() + TIMEOUT.toNanos();
                    try (var stream = track.frames()) {
                        while (frames < 60 && System.nanoTime() < deadline) {
                            var frame = stream.next(Duration.ofMillis(500));
                            if (frame.isPresent()) {
                                frames++;
                                if (frame.get().keyFrame() && isVp8KeyFrame(frame.get().data())) {
                                    keyFrames++;
                                }
                            }
                        }
                    }
                    var inbound = parley.pc.getStats().all(InboundRtpStreamStats.class).stream()
                            .filter(stats -> stats.kind() == MediaKind.VIDEO).findFirst().orElseThrow();
                    assertTrue(lossy.dropped() > 0, "no packet was dropped");
                    assertTrue(frames >= 60 && keyFrames >= 1, frames + " frames, " + keyFrames + " key frames, "
                            + lossy.dropped() + " packets dropped; " + inbound);
                    assertTrue(inbound.nackCount() > 0, "no NACK sent: " + inbound);
                    assertTrue(inbound.retransmittedPacketsReceived() > 0, "no retransmission received: " + inbound);
                    var resent = page.poll("""
                            const all = await ctx.stats();
                            return String(all.filter(s => s.type === 'outbound-rtp' && s.kind === 'video')
                                .reduce((sum, s) => sum + (s.retransmittedPacketsSent || 0), 0));
                            """, text -> Long.parseLong(text) > 0, TIMEOUT, "retransmitted packets");
                    assertTrue(Long.parseLong(resent) > 0);
                });
    }

    @Test
    @DisplayName("raises its target bitrate above 1 Mbps on the browser's congestion control feedback")
    void congestionControlToBrowser(TestInfo info, TestReporter reporter) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var video = LocalTrack.video("parley-video");
            parley.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"), ParleyPeer.mime("video/rtx")));
            var offer = parley.offer();
            var answer = page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer)));
            parley.accept(answer);
            report(reporter, browser().name() + " answers feedback", answer.lines()
                    .filter(line -> line.contains("transport-cc") || line.contains("ccfb")
                            || line.contains("transport-wide-cc"))
                    .collect(Collectors.joining(" | ")));
            parley.awaitConnected();
            // Frames sized as an encoder following the target would size them, so the sender is never the limit
            try (var _ = adaptiveWriter(video)) {
                var target = PeerConnectionScenariosTest.waitForTarget(video,
                        bitrate -> bitrate > CONGESTION_THRESHOLD_BPS);
                report(reporter, "Parley's target on " + browser().name() + "'s feedback", target + " bps");
                assertTrue(target > CONGESTION_THRESHOLD_BPS, "Parley's target rose only to " + target
                        + " bps on " + browser().name() + "'s feedback; the browser received "
                        + page.run("""
                        const all = await ctx.stats();
                        return all.filter(s => s.type === 'inbound-rtp' && s.kind === 'video')
                            .map(s => s.packetsReceived + ' packets, ' + s.bytesReceived + ' bytes, '
                                + (s.packetsLost || 0) + ' lost').join('; ');
                        """));
            }
        });
    }

    @Test
    @DisplayName("raises the browser's bandwidth estimate above 1 Mbps with Parley's congestion control feedback")
    void congestionControlFromBrowser(TestInfo info, TestReporter reporter) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, true, UnaryOperator.identity(), (page, parley) -> {
            parley.pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
            parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"), ParleyPeer.mime("video/rtx")));
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s, await ctx.media({video: {width: 960, height: 540}}));
                    """.formatted(js(offer))));
            parley.awaitConnected();
            var track = parley.awaitTrack(MediaKind.VIDEO);
            var draining = Thread.ofVirtual().start(() -> {
                try (var frames = track.frames()) {
                    while (!Thread.currentThread().isInterrupted()) {
                        frames.next(Duration.ofMillis(500));
                    }
                } catch (InterruptedException _) {
                    // stopped
                }
            });
            try {
                // The browser's own estimate: availableOutgoingBitrate on its selected pair, else the target its
                // congestion controller gives the encoder (Firefox reports only the latter), else the bitrate Parley
                // receives, which the encoder sends only as far as the estimate allows
                var deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
                var estimate = OptionalLong.empty();
                var received = 0L;
                var lastBytes = receivedVideoBytes(parley);
                var lastNanos = System.nanoTime();
                while (System.nanoTime() < deadline) {
                    Thread.sleep(1000);
                    var reported = page.run("""
                            const all = await ctx.stats();
                            const byId = Object.fromEntries(all.map(s => [s.id, s]));
                            const transport = all.find(s => s.type === 'transport');
                            let pair = transport && transport.selectedCandidatePairId
                                ? byId[transport.selectedCandidatePairId] : null;
                            if (!pair) pair = all.find(s => s.type === 'candidate-pair' && s.nominated);
                            if (pair && pair.availableOutgoingBitrate > 0) {
                              return String(Math.round(pair.availableOutgoingBitrate));
                            }
                            const targets = all.filter(s => s.type === 'outbound-rtp' && s.kind === 'video'
                                && s.targetBitrate > 0);
                            return String(targets.length === 0 ? -1
                                : Math.round(targets.reduce((sum, s) => sum + s.targetBitrate, 0)));
                            """);
                    var bytes = receivedVideoBytes(parley);
                    var nanos = System.nanoTime();
                    received = (bytes - lastBytes) * 8 * 1_000_000_000L / Math.max(1, nanos - lastNanos);
                    lastBytes = bytes;
                    lastNanos = nanos;
                    var available = Long.parseLong(reported.strip());
                    estimate = available > 0 ? OptionalLong.of(available) : OptionalLong.empty();
                    if (estimate.orElse(received) > CONGESTION_THRESHOLD_BPS) {
                        break;
                    }
                }
                report(reporter, browser().name() + "'s estimate on Parley's feedback", estimate.isPresent()
                        ? estimate.getAsLong() + " bps" : "not reported");
                report(reporter, "bitrate Parley received from " + browser().name(), received + " bps");
                assertTrue(estimate.orElse(received) > CONGESTION_THRESHOLD_BPS, browser().name()
                        + "'s estimate " + (estimate.isPresent() ? estimate.getAsLong() + " bps" : "not reported")
                        + ", Parley received " + received + " bps; the browser sends " + page.run("""
                        const all = await ctx.stats();
                        return JSON.stringify(all.filter(s => s.type === 'outbound-rtp' && s.kind === 'video'));
                        """) + "; " + parley.pc.getStats().all(InboundRtpStreamStats.class));
            } finally {
                draining.interrupt();
                draining.join();
            }
        });
    }

    /// The bitrate both congestion control scenarios require the estimate to pass, in bits per second: above the
    /// 300 kbps start rate a feedback bug would leave a sender at, below what either side's probes reach on a
    /// loopback path.
    static final long CONGESTION_THRESHOLD_BPS = 1_000_000;

    /// {@return the payload bytes of video Parley received, over every inbound video stream}
    private static long receivedVideoBytes(ParleyPeer parley) {
        return parley.pc.getStats().all(InboundRtpStreamStats.class).stream()
                .filter(stats -> stats.kind() == MediaKind.VIDEO).mapToLong(InboundRtpStreamStats::bytesReceived)
                .sum();
    }

    /// {@return a writer of synthetic video frames at 30 fps, a key frame every second, each sized as an encoder
    /// following the track's target bitrate would size it, between 1,000 and 16,000 bytes}
    private static PeerConnectionScenariosTest.Writer adaptiveWriter(LocalVideoTrack track) {
        var count = new int[1];
        return new PeerConnectionScenariosTest.Writer(() -> {
            var keyFrame = count[0] % 30 == 0;
            var size = (int) Math.clamp(track.targetBitrate().orElse(0) / 8 / 30, 1000, 16000);
            track.write(PeerConnectionScenariosTest.videoFrame(count[0] * 3000L, size, keyFrame));
            count[0]++;
        }, Duration.ofMillis(33));
    }

    @Test
    @DisplayName("adds a video track mid-call, replaces it and removes it, the audio flowing throughout")
    void addReplaceAndRemoveTrack(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var audio = LocalTrack.audio("parley-audio");
            parley.pc.addTrack(audio, "parley");
            preferOpusAndVp8(parley);
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer))));
            parley.awaitConnected();
            try (var _ = Fixture.opus().loop(audio)) {
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                var video = LocalTrack.video("parley-video");
                var sender = parley.pc.addTrack(video, "parley");
                preferOpusAndVp8(parley);
                var added = parley.offer();
                assertEquals(2, mediaSections(added).size(), "the re-offer adds one video section:\n" + added);
                parley.accept(page.run("return await ctx.answer(%s);".formatted(js(added))));
                var mid = transceiverOf(parley, sender).mid().orElseThrow();
                try (var _ = Fixture.video("vp8.bin").loop(video)) {
                    awaitBrowserGrowth(page, "video", mid, "framesDecoded", 10);
                    awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                }
                var replacement = LocalTrack.video("parley-video-2");
                sender.replaceTrack(replacement);
                try (var _ = Fixture.video("vp8.bin").loop(replacement)) {
                    awaitBrowserGrowth(page, "video", mid, "framesDecoded", 10);
                    parley.pc.removeTrack(sender);
                    var removed = parley.offer();
                    var removedSection = section(removed, mid);
                    assertTrue(removedSection.contains("a=recvonly") || removedSection.contains("a=inactive"),
                            "the removed track's section still sends:\n" + removed);
                    parley.accept(page.run("return await ctx.answer(%s);".formatted(js(removed))));
                    page.poll("""
                            const t = ctx.pc.getTransceivers().find(t => t.mid === %s);
                            return t ? String(t.currentDirection) : 'missing';
                            """.formatted(js(mid)), "inactive"::equals, TIMEOUT, "the video transceiver inactive");
                    assertBrowserStalled(page, "video", mid, "packetsReceived");
                }
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
            }
        });
    }

    @ParameterizedTest(name = "{0} holds")
    @EnumSource(Offerer.class)
    @DisplayName("holds and resumes a call through the direction, the media stopping and flowing again both ways")
    void holdAndResume(Offerer holder, TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var audio = LocalTrack.audio("parley-audio");
            var transceiver = parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDRECV));
            preferOpusAndVp8(parley);
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s, await ctx.media({audio: true}));
                    """.formatted(js(offer))));
            parley.awaitConnected();
            var remote = parley.awaitTrack(MediaKind.AUDIO);
            try (var _ = Fixture.opus().loop(audio)) {
                assertAudioFrames(remote, 25);
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                for (var held : List.of(true, false)) {
                    if (holder == Offerer.PARLEY) {
                        transceiver.setDirection(held ? TransceiverDirection.INACTIVE : TransceiverDirection.SENDRECV);
                        parley.accept(page.run("return await ctx.answer(%s);".formatted(js(parley.offer()))));
                    } else {
                        var reoffer = page.run("""
                                ctx.pc.getTransceivers()[0].direction = %s;
                                return await ctx.offer();
                                """.formatted(js(held ? "inactive" : "sendrecv")));
                        assertTrue(reoffer.contains(held ? "a=inactive" : "a=sendrecv"), reoffer);
                        page.run("await ctx.accept(%s);".formatted(js(parley.answer(reoffer, () -> {
                        }))));
                    }
                    var expected = held ? TransceiverDirection.INACTIVE : TransceiverDirection.SENDRECV;
                    assertEquals(Optional.of(expected), transceiver.currentDirection(), "Parley's direction");
                    if (held) {
                        // the frames the jitter buffer held when the sender stopped drain first
                        Thread.sleep(1000);
                        var during = MidCallRenegotiationTest.frames(remote, Duration.ofSeconds(1));
                        assertTrue(during < 10, during + " frames from " + browser().name() + " while held");
                        assertBrowserStalled(page, "audio", "", "packetsReceived");
                    } else {
                        assertAudioFrames(remote, 25);
                        awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                    }
                }
            }
        });
    }

    @Test
    @DisplayName("stops a video transceiver mid-call and recycles its rejected section for a new track")
    void stopAndRecycle(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var audio = LocalTrack.audio("parley-audio");
            var first = LocalTrack.video("parley-video");
            parley.pc.addTrack(audio, "parley");
            var firstSender = parley.pc.addTrack(first, "parley");
            preferOpusAndVp8(parley);
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer))));
            parley.awaitConnected();
            var firstTransceiver = transceiverOf(parley, firstSender);
            var firstMid = firstTransceiver.mid().orElseThrow();
            var index = mediaSections(offer).indexOf(section(offer, firstMid));
            try (var _ = Fixture.opus().loop(audio); var _ = Fixture.video("vp8.bin").loop(first)) {
                awaitBrowserGrowth(page, "video", firstMid, "framesDecoded", 10);
            }
            firstTransceiver.stop();
            var stopped = parley.offer();
            assertTrue(mediaSections(stopped).get(index).startsWith("m=video 0 "),
                    "the stopped transceiver's section is not rejected:\n" + stopped);
            parley.accept(page.run("return await ctx.answer(%s);".formatted(js(stopped))));
            page.poll("""
                    const t = ctx.pc.getTransceivers().find(t => t.mid === %s);
                    return t ? String(t.currentDirection) : 'gone';
                    """.formatted(js(firstMid)), text -> text.equals("stopped") || text.equals("gone"), TIMEOUT,
                    "the browser's transceiver stopped");
            var second = LocalTrack.video("parley-video-2");
            var secondSender = parley.pc.addTrack(second, "parley");
            preferOpusAndVp8(parley);
            var recycled = parley.offer();
            assertEquals(mediaSections(stopped).size(), mediaSections(recycled).size(),
                    "the new track did not take the rejected section:\n" + recycled);
            parley.accept(page.run("return await ctx.answer(%s);".formatted(js(recycled))));
            var secondMid = transceiverOf(parley, secondSender).mid().orElseThrow();
            assertNotEquals(firstMid, secondMid, "a recycled section takes a new mid");
            assertEquals(index, mediaSections(recycled).indexOf(section(recycled, secondMid)),
                    "the new track's section index");
            try (var _ = Fixture.opus().loop(audio); var _ = Fixture.video("vp8.bin").loop(second)) {
                awaitBrowserGrowth(page, "video", secondMid, "framesDecoded", 10);
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
            }
        });
    }

    @ParameterizedTest(name = "{0} is polite")
    @EnumSource(Offerer.class)
    @DisplayName("resolves offer glare with the browser by rolling back the polite side's offer, both changes applied")
    void glare(Offerer polite, TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var audio = LocalTrack.audio("parley-audio");
            var transceiver = parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDRECV));
            preferOpusAndVp8(parley);
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s, await ctx.media({audio: true}));
                    """.formatted(js(parley.offer()))));
            parley.awaitConnected();
            var remote = parley.awaitTrack(MediaKind.AUDIO);
            try (var _ = Fixture.opus().loop(audio)) {
                assertAudioFrames(remote, 25);
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                // Parley adds a data channel and the browser stops sending, each setting its offer before it has
                // seen the other's; neither offer adds a media section, whose header extension ids the other side
                // would see reassigned (Chrome refuses that even for a section it rolled back)
                var channel = parley.createDataChannel("chat");
                parley.pc.setLocalDescription(parley.pc.createOffer());
                var parleyOffer = parley.pc.localDescription().orElseThrow().sdp();
                var browserOffer = page.run("""
                        ctx.pc.getTransceivers()[0].direction = 'recvonly';
                        return await ctx.offer();
                        """);
                if (polite == Offerer.PARLEY) {
                    page.run("await ctx.accept(%s);".formatted(js(parley.answer(browserOffer, () -> {
                    }))));
                    assertEquals(SignalingState.STABLE, parley.pc.signalingState(), "Parley after rolling back");
                    // the data channel the rollback undid is offered again
                    parley.accept(page.run("return await ctx.answer(%s);".formatted(js(parley.offer()))));
                } else {
                    parley.accept(page.run("""
                            await ctx.pc.setRemoteDescription({type: 'offer', sdp: %s});
                            await ctx.pc.setLocalDescription(await ctx.pc.createAnswer());
                            await ctx.gathered();
                            return ctx.pc.localDescription.sdp;
                            """.formatted(js(parleyOffer))));
                }
                assertEquals(SignalingState.STABLE, parley.pc.signalingState(), "Parley after the glare");
                assertEquals("stable", page.run("return ctx.pc.signalingState;"), "the browser after the glare");
                assertEquals(Optional.of(TransceiverDirection.SENDONLY), transceiver.currentDirection(),
                        "the browser's change, after the glare");
                assertGreetingAndEcho(page, channel);
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                Thread.sleep(1000);
                var during = MidCallRenegotiationTest.frames(remote, Duration.ofSeconds(1));
                assertTrue(during < 10, during + " frames from " + browser().name() + " after it stopped sending");
            }
        });
    }

    @Test
    @DisplayName("resolves glare between two offers that add audio by rolling Parley's back, the tracks paired")
    void glareAddingTracks(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var channel = parley.createDataChannel("chat");
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer))));
            parley.awaitConnected();
            assertGreetingAndEcho(page, channel);
            var audio = LocalTrack.audio("parley-audio");
            parley.pc.addTrack(audio, "parley");
            preferOpusAndVp8(parley);
            // both sides add audio and set their offer before either has seen the other's
            parley.pc.setLocalDescription(parley.pc.createOffer());
            var parleyOffer = parley.pc.localDescription().orElseThrow().sdp();
            var browserOffer = page.run("""
                    const media = await ctx.media({audio: true});
                    ctx.pc.addTrack(media.getAudioTracks()[0], media);
                    return await ctx.offer();
                    """);
            // Parley, the polite side, rolls its offer back; its audio transceiver, still unassociated, takes the
            // browser's audio section, so one round carries both tracks
            var answer = parley.answer(browserOffer, () -> preferOpusAndVp8(parley));
            assertTrue(parley.pc.getTransceivers().stream().filter(t -> t.kind() == MediaKind.AUDIO).count() == 1,
                    "the rollback left a second audio transceiver: " + parley.pc.getTransceivers());
            page.run("await ctx.accept(%s);".formatted(js(answer)));
            assertTrue(parleyOffer.contains("m=audio"), parleyOffer);
            assertEquals(SignalingState.STABLE, parley.pc.signalingState(), "Parley after the glare");
            assertEquals("stable", page.run("return ctx.pc.signalingState;"), "the browser after the glare");
            var remote = parley.awaitTrack(MediaKind.AUDIO);
            try (var _ = Fixture.opus().loop(audio)) {
                assertAudioFrames(remote, 25);
                awaitBrowserGrowth(page, "audio", "", "packetsReceived", 25);
                channel.send("after glare");
                var deadline = System.nanoTime() + TIMEOUT.toNanos();
                Optional<DataChannelMessage> echo;
                do {
                    echo = channel.receive(Duration.ofNanos(Math.max(1, deadline - System.nanoTime())));
                } while (echo.isPresent() && !echo.get().equals(new DataChannelMessage.Text("echo:after glare")));
                assertTrue(echo.isPresent(), "no echo after the glare");
            }
        });
    }

    @Test
    @DisplayName("switches the video codec of a running stream from VP8 to VP9 by renegotiating")
    void codecSwitch(TestInfo info) throws Exception {
        scenario(info, Browser.LaunchOptions.DEFAULT, false, UnaryOperator.identity(), (page, parley) -> {
            var video = LocalTrack.video("parley-video");
            var transceiver = parley.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            preferOpusAndVp8(parley);
            var offer = parley.offer();
            parley.accept(page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer))));
            parley.awaitConnected();
            var mid = transceiver.mid().orElseThrow();
            try (var _ = Fixture.video("vp8.bin").loop(video)) {
                awaitBrowserGrowth(page, "video", mid, "framesDecoded", 10);
            }
            parley.preferCodecs(MediaKind.VIDEO, List.of(VideoFormat.VP9::matches, ParleyPeer.mime("video/rtx")));
            var switched = parley.offer();
            var answer = page.run("return await ctx.answer(%s);".formatted(js(switched)));
            parley.accept(answer);
            var first = section(answer, mid).lines().filter(line -> line.startsWith("a=rtpmap:")).findFirst()
                    .orElseThrow();
            assertTrue(first.toUpperCase(Locale.ROOT).contains(" VP9/90000"), "the answer's first format: " + first);
            try (var _ = Fixture.video("vp9.bin").loop(video)) {
                var decoded = page.poll(BROWSER_INBOUND.formatted(js("video"), js(mid)), text -> {
                    var stats = BrowserPage.parseReport(text);
                    return stats.getOrDefault("mimeType", "").equalsIgnoreCase("video/VP9")
                            && number(stats, "framesDecoded") > 0;
                }, TIMEOUT, "VP9 frames decoded after the switch");
                var before = number(BrowserPage.parseReport(decoded), "framesDecoded");
                awaitBrowserGrowth(page, "video", mid, "framesDecoded", 10);
                assertTrue(number(browserInbound(page, "video", mid), "framesDecoded") > before);
            }
        });
    }

    @Test
    @DisplayName("sends VP8 protected by RED and ULPFEC that the browser receives under loss")
    void ulpfecToBrowser(TestInfo info, TestReporter reporter) throws Exception {
        var lossy = new LossyStack(LossyStack.Direction.SEND, 10, 300);
        scenario(info, Browser.LaunchOptions.DEFAULT, false, builder -> builder.networkStack(lossy),
                (page, parley) -> {
                    requireBrowserCodec(page, "video", "video/ulpfec");
                    var video = LocalTrack.video("parley-video");
                    var transceiver = parley.pc.addTransceiver(video,
                            TransceiverInit.of(TransceiverDirection.SENDONLY));
                    parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"),
                            ParleyPeer.mime("video/red"), ParleyPeer.mime("video/ulpfec")));
                    var offer = parley.offer();
                    var answer = page.run("""
                            ctx.create();
                            return await ctx.answer(%s);
                            """.formatted(js(offer)));
                    assertTrue(answer.contains(" ulpfec/90000") && answer.contains(" red/90000"),
                            "the browser did not accept RED and ULPFEC:\n" + answer);
                    parley.accept(answer);
                    parley.awaitConnected();
                    var mid = transceiver.mid().orElseThrow();
                    try (var _ = Fixture.video("vp8.bin").loop(video)) {
                        awaitBrowserGrowth(page, "video", mid, "framesDecoded", 60);
                        var stats = browserInbound(page, "video", mid);
                        report(reporter, browser().name() + " inbound under loss", stats.toString());
                        assertTrue(lossy.dropped() > 0, "no packet was dropped");
                        assertTrue(number(stats, "packetsLost") > 0 || number(stats, "fecPacketsReceived") > 0,
                                "the browser saw neither loss nor FEC: " + stats);
                        var fec = Long.parseLong(stats.getOrDefault("fecPacketsReceived", "-1"));
                        if (fec >= 0) {
                            assertTrue(fec > 0, "the browser counted no FEC packet: " + stats);
                        }
                    }
                });
    }

    @Test
    @DisplayName("repairs the browser's video lost on the way in with the ULPFEC it sends when NACK is off")
    void ulpfecFromBrowser(TestInfo info, TestReporter reporter) throws Exception {
        var lossy = new LossyStack(LossyStack.Direction.RECEIVE, 10, 300);
        scenario(info, Browser.LaunchOptions.DEFAULT, false, builder -> builder.networkStack(lossy),
                (page, parley) -> {
                    requireBrowserCodec(page, "video", "video/ulpfec");
                    parley.pc.addTransceiver(MediaKind.VIDEO, TransceiverInit.of(TransceiverDirection.RECVONLY));
                    parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"),
                            ParleyPeer.mime("video/red"), ParleyPeer.mime("video/ulpfec")));
                    // A sender that can retransmit repairs a low-latency path with NACK alone, so the browser is
                    // told Parley takes no NACK and protects its video with FEC instead
                    var offer = withoutNack(parley.offer());
                    parley.accept(page.run("""
                            ctx.create();
                            return await ctx.answer(%s, await ctx.media({video: {width: 640, height: 480}}));
                            """.formatted(js(offer))));
                    parley.awaitConnected();
                    var track = parley.awaitTrack(MediaKind.VIDEO);
                    var frames = 0;
                    var deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
                    InboundRtpStreamStats inbound = null;
                    try (var stream = track.frames()) {
                        while (System.nanoTime() < deadline) {
                            if (stream.next(Duration.ofMillis(500)).isPresent()) {
                                frames++;
                            }
                            // the inbound stream has no stats until its first packet, which a loaded host can
                            // receive after the first poll
                            inbound = parley.pc.getStats().all(InboundRtpStreamStats.class).stream()
                                    .filter(stats -> stats.kind() == MediaKind.VIDEO).findFirst().orElse(inbound);
                            if (frames >= 60 && inbound != null && inbound.fecPacketsReceived() > 0
                                    && inbound.fecPacketsDiscarded() < inbound.fecPacketsReceived()) {
                                break;
                            }
                        }
                    }
                    report(reporter, "Parley's inbound from " + browser().name(), String.valueOf(inbound));
                    assertTrue(lossy.dropped() > 0, "no packet was dropped");
                    assertTrue(frames >= 60, frames + " frames; " + inbound);
                    InteropRequirement.require(inbound != null && inbound.fecPacketsReceived() > 0,
                            browser().name() + " sent no ULPFEC under " + lossy.dropped() + " lost packets: "
                                    + inbound);
                    assertTrue(inbound.fecPacketsDiscarded() < inbound.fecPacketsReceived(),
                            "no FEC packet repaired anything: " + inbound);
                });
    }

    @Test
    @DisplayName("sends VP8 protected by flexfec-03 that the browser receives under loss")
    void flexfecToBrowser(TestInfo info, TestReporter reporter) throws Exception {
        var lossy = new LossyStack(LossyStack.Direction.SEND, 10, 300);
        var codecs = new java.util.ArrayList<Codec>();
        for (var codec : Configuration.builder().build().codecs()) {
            var mime = codec.mimeType().toLowerCase(Locale.ROOT);
            if (!mime.equals("video/ulpfec") && !mime.equals("video/red")) {
                codecs.add(codec);
            }
        }
        // The default configuration may already offer flexfec-03, and a configuration refuses a codec listed twice
        var flexfec = new Codec("video/flexfec-03", 90000, java.util.OptionalInt.empty(),
                Map.of("repair-window", "10000000"));
        if (!codecs.contains(flexfec)) {
            codecs.add(flexfec);
        }
        var options = Browser.LaunchOptions.DEFAULT.withFieldTrials("WebRTC-FlexFEC-03-Advertised",
                "WebRTC-FlexFEC-03");
        scenario(info, options, false, builder -> builder.networkStack(lossy).codecs(codecs), (page, parley) -> {
            var support = page.run("""
                    return RTCRtpReceiver.getCapabilities('video').codecs
                        .some(c => c.mimeType.toLowerCase() === 'video/flexfec-03') ? 'yes' : 'no';
                    """);
            BrowserDifferences.require(browser(), "codec.flexfec-03.receive", support.equals("yes"),
                    browser().name() + " does not receive flexfec-03");
            var video = LocalTrack.video("parley-video");
            var transceiver = parley.pc.addTransceiver(video, TransceiverInit.of(TransceiverDirection.SENDONLY));
            parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"),
                    ParleyPeer.mime("video/flexfec-03")));
            var offer = parley.offer();
            assertTrue(offer.contains("a=ssrc-group:FEC-FR "), "no FEC-FR group in the offer:\n" + offer);
            var answer = page.run("""
                    ctx.create();
                    return await ctx.answer(%s);
                    """.formatted(js(offer)));
            assertTrue(answer.contains(" flexfec-03/90000"), "the browser did not accept flexfec-03:\n" + answer);
            parley.accept(answer);
            parley.awaitConnected();
            var mid = transceiver.mid().orElseThrow();
            try (var _ = Fixture.video("vp8.bin").loop(video)) {
                awaitBrowserGrowth(page, "video", mid, "framesDecoded", 60);
                var stats = browserInbound(page, "video", mid);
                report(reporter, browser().name() + " inbound under loss", stats.toString());
                assertTrue(lossy.dropped() > 0, "no packet was dropped");
                assertTrue(number(stats, "fecPacketsReceived") > 0, "the browser counted no FlexFEC packet: "
                        + stats);
            }
        });
    }

    @ParameterizedTest(name = "{0} sends")
    @EnumSource(Offerer.class)
    @DisplayName("carries Opus in RED in either direction, the receiver playing it out")
    void opusRed(Offerer sender, TestInfo info, TestReporter reporter) throws Exception {
        // what the browser sends is counted on the wire, since both sides' statistics name the Opus inside the RED;
        // one audio packet in ten is lost, which the redundant copies repair
        var lossy = new LossyStack(LossyStack.Direction.RECEIVE, 10, 0);
        scenario(info, Browser.LaunchOptions.DEFAULT, false, builder -> builder.networkStack(lossy),
                (page, parley) -> {
            BrowserDifferences.require(browser(), "codec.audio-red", browserOffers(page, "audio", "audio/red"),
                    browser().name() + " has no audio/red");
            List<Predicate<Codec>> redFirst = List.of(ParleyPeer.mime("audio/red"), ParleyPeer.mime("audio/opus"));
            if (sender == Offerer.PARLEY) {
                var audio = LocalTrack.audio("parley-audio");
                parley.pc.addTransceiver(audio, TransceiverInit.of(TransceiverDirection.SENDONLY));
                parley.preferCodecs(MediaKind.AUDIO, redFirst);
                var offer = parley.offer();
                var answer = page.run("""
                        ctx.create();
                        return await ctx.answer(%s);
                        """.formatted(js(offer)));
                var formats = mediaSections(answer).getFirst().lines().findFirst().orElseThrow();
                assertTrue(answer.contains(" red/48000/2"), "the browser did not accept RED:\n" + answer);
                parley.accept(answer);
                parley.awaitConnected();
                try (var _ = Fixture.opus().loop(audio)) {
                    // Parley sends every packet as RED once RED is negotiated; the browser unwraps it and reports
                    // the Opus inside, so its play-out, not its codec statistics, shows the RED was understood
                    awaitBrowserGrowth(page, "audio", "", "totalSamplesReceived", 96_000);
                    var stats = browserInbound(page, "audio", "");
                    report(reporter, browser().name() + " answers " + formats + ", receives", stats.toString());
                    assertEquals(0, number(stats, "packetsLost"), "the browser's inbound audio: " + stats);
                }
            } else {
                var offer = page.run("""
                        const pc = ctx.create();
                        const media = await ctx.media({audio: true});
                        const transceiver = pc.addTransceiver(media.getAudioTracks()[0], {direction: 'sendonly'});
                        const codecs = RTCRtpSender.getCapabilities('audio').codecs;
                        const red = codecs.filter(c => c.mimeType.toLowerCase() === 'audio/red');
                        const opus = codecs.filter(c => c.mimeType.toLowerCase() === 'audio/opus');
                        transceiver.setCodecPreferences([...red, ...opus]);
                        return await ctx.offer();
                        """);
                var answer = parley.answer(offer, () -> parley.preferCodecs(MediaKind.AUDIO, redFirst));
                assertTrue(answer.contains(" red/48000/2"), "Parley did not accept RED:\n" + answer);
                var formats = mediaSections(answer).getFirst().lines().findFirst().orElseThrow().split(" ");
                assertTrue(answer.contains("a=rtpmap:" + formats[3] + " red/48000/2"),
                        "Parley's answer does not ask for RED first:\n" + answer);
                page.run("await ctx.accept(%s);".formatted(js(answer)));
                parley.awaitConnected();
                var redPayloadType = Integer.parseInt(formats[3]);
                assertAudioFrames(parley.awaitTrack(MediaKind.AUDIO), 100);
                var types = lossy.receivedPayloadTypes();
                assertTrue(lossy.dropped() > 0, "no packet was dropped");
                assertTrue(types.getOrDefault(redPayloadType, 0L) >= 100, browser().name()
                        + " did not send RED (payload type " + redPayloadType + "); payload types " + types);
            }
        });
    }

    /// The script that reports the browser's inbound stream of a kind (`%s`, a string literal), the one of a mid
    /// (`%s`, `""` for any) with the most packets, as `key=value` lines; `fecPacketsReceived` is `-1` when the browser
    /// does not report it.
    private static final String BROWSER_INBOUND = """
            const kind = %s, mid = %s;
            const list = (await ctx.inbound(kind)).filter(s => mid === '' || s.mid === mid);
            if (list.length === 0) return '';
            const s = list.reduce((a, b) => (b.packetsReceived || 0) > (a.packetsReceived || 0) ? b : a);
            const field = name => s[name] === undefined ? -1 : s[name];
            return ['packetsReceived=' + (s.packetsReceived || 0), 'framesDecoded=' + (s.framesDecoded || 0),
                'totalSamplesReceived=' + (s.totalSamplesReceived || 0), 'packetsLost=' + (s.packetsLost || 0),
                'fecPacketsReceived=' + field('fecPacketsReceived'),
                'fecPacketsDiscarded=' + field('fecPacketsDiscarded'), 'mimeType=' + s.mimeType,
                'mid=' + (s.mid || '')].join('\\n');
            """;

    /// {@return the browser's inbound stream of `kind` on `mid` (`""` for any), as [#BROWSER_INBOUND] reports it}
    private static Map<String, String> browserInbound(BrowserPage page, String kind, String mid)
            throws InterruptedException {
        return BrowserPage.parseReport(page.run(BROWSER_INBOUND.formatted(js(kind), js(mid))));
    }

    /// Waits until a counter of the browser's inbound stream of `kind` on `mid` grew by `delta` from now.
    private static void awaitBrowserGrowth(BrowserPage page, String kind, String mid, String counter, long delta)
            throws InterruptedException {
        var start = number(browserInbound(page, kind, mid), counter);
        page.poll(BROWSER_INBOUND.formatted(js(kind), js(mid)),
                text -> number(BrowserPage.parseReport(text), counter) >= start + delta, TIMEOUT,
                kind + " " + counter + " on mid '" + mid + "' growing by " + delta + " from " + start);
    }

    /// Checks that a counter of the browser's inbound stream of `kind` on `mid` stays (nearly) still for a second
    /// and a half, after a second in which packets already in flight may still arrive.
    private static void assertBrowserStalled(BrowserPage page, String kind, String mid, String counter)
            throws InterruptedException {
        Thread.sleep(1000);
        var before = number(browserInbound(page, kind, mid), counter);
        Thread.sleep(1500);
        var after = number(browserInbound(page, kind, mid), counter);
        assertTrue(after - before <= 2, kind + " " + counter + " on mid '" + mid + "' went from " + before + " to "
                + after + " while it should have stopped");
    }

    /// Skips the scenario, or fails it in a required run, when the browser does not offer `mimeType` for `kind`.
    private void requireBrowserCodec(BrowserPage page, String kind, String mimeType) throws InterruptedException {
        InteropRequirement.require(browserOffers(page, kind, mimeType), browser().name() + " does not offer "
                + mimeType);
    }

    /// {@return whether the browser both sends and receives `mimeType` for `kind`}
    private static boolean browserOffers(BrowserPage page, String kind, String mimeType) throws InterruptedException {
        return page.run("""
                const has = list => list.codecs.some(c => c.mimeType.toLowerCase() === %s);
                return has(RTCRtpReceiver.getCapabilities(%s)) && has(RTCRtpSender.getCapabilities(%s)) ? 'yes' : 'no';
                """.formatted(js(mimeType), js(kind), js(kind))).equals("yes");
    }

    /// {@return the transceiver of `sender`}
    private static RtpTransceiver transceiverOf(ParleyPeer parley, RtpSender sender) {
        return parley.pc.getTransceivers().stream().filter(transceiver -> transceiver.sender() == sender)
                .findFirst().orElseThrow();
    }

    /// {@return the media sections of `sdp`, each from its `m=` line to the next}
    static List<String> mediaSections(String sdp) {
        var sections = new java.util.ArrayList<String>();
        StringBuilder current = null;
        for (var line : sdp.lines().toList()) {
            if (line.startsWith("m=")) {
                if (current != null) {
                    sections.add(current.toString());
                }
                current = new StringBuilder();
            }
            if (current != null) {
                current.append(line).append("\r\n");
            }
        }
        if (current != null) {
            sections.add(current.toString());
        }
        return sections.stream().filter(section -> !section.startsWith("m=application")).toList();
    }

    /// {@return the media section of `sdp` whose `a=mid` is `mid`}
    static String section(String sdp, String mid) {
        return mediaSections(sdp).stream().filter(section -> section.contains("\r\na=mid:" + mid + "\r\n"))
                .findFirst().orElseThrow(() -> new AssertionError("no section with mid " + mid + " in\n" + sdp));
    }

    /// {@return `sdp` without its `a=rtcp-fb:<pt> nack` lines (the `nack pli` ones stay)}
    static String withoutNack(String sdp) {
        return sdp.lines().filter(line -> !line.matches("a=rtcp-fb:\\S+ nack"))
                .collect(Collectors.joining("\r\n", "", "\r\n"));
    }

    /// Runs `body` with a new Parley connection and the page open in the browser under test, writing
    /// [InteropDiagnostics] into the failure when it throws.
    ///
    /// @param options   how the browser is set up
    /// @param synthetic whether the page generates its media instead of using fake devices
    /// @param configure what the scenario changes in Parley's configuration
    void scenario(TestInfo info, Browser.LaunchOptions options, boolean synthetic,
                  UnaryOperator<Configuration.Builder> configure, Scenario body) throws Exception {
        var executable = browser().executable();
        InteropRequirement.require(executable.isPresent(), "no " + browser().name() + ": set parley."
                + browser().name() + " or PARLEY_" + browser().name().toUpperCase(Locale.ROOT));
        var configuration = configure.apply(Configuration.builder().tcpCandidates(false)).build();
        BrowserChecks.begin(browser(), info.getTestMethod().map(java.lang.reflect.Method::getName).orElse("-")
                + " " + info.getDisplayName());
        var aborted = false;
        var failed = true;
        try (var page = BrowserPage.open(browser(), executable.get(), options, synthetic);
             var parley = ParleyPeer.create(configuration)) {
            try {
                BrowserDifferences.within(() -> body.run(page, parley));
            } catch (TestAbortedException skipped) {
                throw skipped;
            } catch (Throwable failure) {
                failure.addSuppressed(new AssertionError(InteropDiagnostics.dump(
                        browser().name() + "-" + info.getDisplayName(), page, parley)));
                failure.addSuppressed(new AssertionError(sourceHealth(page)));
                throw failure;
            }
            failed = false;
        } catch (TestAbortedException skipped) {
            aborted = true;
            failed = false;
            throw skipped;
        } finally {
            BrowserChecks.end(aborted, failed);
        }
    }

    /// {@return the page's source health with its classification of a failure: "source" when the page's own media
    /// sources produced nothing, so the failure says nothing about Parley}
    private static String sourceHealth(BrowserPage page) {
        try {
            var report = page.run("return await ctx.sourceHealth();", Duration.ofSeconds(5));
            var fields = BrowserPage.parseReport(report.replace(' ', '\n'));
            var silent = fields.entrySet().stream().anyMatch(entry -> (entry.getKey().endsWith(".frames")
                    || entry.getKey().endsWith(".framesEncoded")) && entry.getValue().equals("0"))
                    || fields.getOrDefault("audioContexts", "").matches(".*(suspended|closed).*");
            return "page source health (" + (silent ? "classified: source, the page's own media produced nothing"
                    : "the page's media flowed") + "): " + report.replace('\n', ';');
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return "page source health: interrupted";
        } catch (RuntimeException | AssertionError exception) {
            return "page source health unavailable: " + exception.getMessage();
        }
    }

    /// {@return whether a datagram sent to the multicast DNS group from this host comes back to a member socket on
    /// the same host, as a browser's mDNS answers must for Parley to see them}
    private static boolean multicastLoops() {
        var group = new InetSocketAddress(InetAddress.ofLiteral("224.0.0.251"), 5353);
        try (var socket = new MulticastSocket(null)) {
            socket.setReuseAddress(true);
            socket.bind(new InetSocketAddress(5353));
            socket.joinGroup(group, null);
            socket.setSoTimeout(200);
            // A one-byte datagram, which no multicast DNS listener takes for a message
            var token = new byte[]{(byte) ThreadLocalRandom.current().nextInt()};
            var deadline = System.nanoTime() + Duration.ofSeconds(2).toNanos();
            while (System.nanoTime() < deadline) {
                socket.send(new DatagramPacket(token, 1, group));
                try {
                    var packet = new DatagramPacket(new byte[1500], 1500);
                    while (true) {
                        socket.receive(packet);
                        if (packet.getLength() == 1 && packet.getData()[0] == token[0]) {
                            return true;
                        }
                    }
                } catch (SocketTimeoutException _) {
                    // send again
                }
            }
            return false;
        } catch (IOException _) {
            return false;
        }
    }

    /// Publishes a finding to JUnit and prints it, so the build log and the surefire report show it.
    private static void report(TestReporter reporter, String key, String value) {
        reporter.publishEntry(key, value);
        System.out.println("[interop] " + key + ": " + value);
    }

    /// Limits every transceiver to the fixtures' formats, Opus and VP8 with its retransmission format.
    private static void preferOpusAndVp8(ParleyPeer parley) {
        parley.preferCodecs(MediaKind.AUDIO, List.of(ParleyPeer.mime("audio/opus")));
        parley.preferCodecs(MediaKind.VIDEO, List.of(ParleyPeer.mime("video/VP8"), ParleyPeer.mime("video/rtx")));
    }

    /// Checks the browser's greeting on a `chat` channel and an echo of a ping; a greeting the page sent again,
    /// because the browser's statistics had not counted the first yet, is skipped.
    private void assertGreetingAndEcho(BrowserPage page, DataChannel channel) throws Exception {
        assertTrue(channel.awaitOpen(TIMEOUT), "the data channel did not open: " + channel);
        var greeting = new DataChannelMessage.Text("hello from " + browser().name());
        var first = channel.receive(TIMEOUT);
        assertTrue(first.isPresent(), "no greeting from " + browser().name() + " on " + channel + ", "
                + channel.statistics());
        assertEquals(greeting, first.get());
        channel.send("ping");
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        Optional<DataChannelMessage> reply;
        do {
            reply = channel.receive(Duration.ofNanos(Math.max(1, deadline - System.nanoTime())));
        } while (reply.isPresent() && reply.get().equals(greeting));
        assertEquals(new DataChannelMessage.Text("echo:ping"), reply.orElseThrow(
                () -> new AssertionError("no echo on " + channel + "; " + page.latestReport())));
    }

    /// Reads `count` audio frames, each non-empty (an Opus frame starts with its TOC byte).
    private static void assertAudioFrames(RemoteTrack track, int count) throws InterruptedException {
        var frames = 0;
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        try (var stream = track.frames()) {
            while (frames < count && System.nanoTime() < deadline) {
                var frame = stream.next(Duration.ofMillis(500));
                if (frame.isPresent()) {
                    assertTrue(frame.get().data().remaining() > 0);
                    frames++;
                }
            }
        }
        assertTrue(frames >= count, "audio frames from the browser: " + frames);
    }

    /// Reads video frames until one flagged as a key frame satisfies `decodable`.
    private static void assertKeyFrame(RemoteTrack track, Predicate<ByteBuffer> decodable, String format)
            throws InterruptedException {
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        var frames = 0;
        var keyFrames = 0;
        try (var stream = track.frames()) {
            while (System.nanoTime() < deadline) {
                var frame = stream.next(Duration.ofMillis(500));
                if (frame.isEmpty()) {
                    continue;
                }
                frames++;
                if (frame.get().keyFrame()) {
                    keyFrames++;
                    if (decodable.test(frame.get().data())) {
                        return;
                    }
                }
            }
        }
        throw new AssertionError("no decodable " + format + " key frame from the browser among " + frames
                + " frames (" + keyFrames + " flagged as key frames)");
    }

    /// {@return whether a VP8 frame is a key frame with the start code}
    static boolean isVp8KeyFrame(ByteBuffer data) {
        var start = data.position();
        return data.remaining() > 10 && (data.get(start) & 1) == 0 && (data.get(start + 3) & 0xff) == 0x9d
                && (data.get(start + 4) & 0xff) == 0x01 && (data.get(start + 5) & 0xff) == 0x2a;
    }

    /// {@return the types of the NAL units of an Annex B access unit}
    static Set<Integer> nalTypes(ByteBuffer data) {
        var types = new HashSet<Integer>();
        var end = data.limit();
        for (var index = data.position(); index + 3 < end; index++) {
            if (data.get(index) == 0 && data.get(index + 1) == 0 && data.get(index + 2) == 1) {
                types.add(data.get(index + 3) & 0x1f);
                index += 2;
            }
        }
        return types;
    }

    /// {@return the types of the OBUs of an AV1 temporal unit in low-overhead bitstream format}
    static Set<Integer> obuTypes(ByteBuffer data) {
        var types = new HashSet<Integer>();
        var index = data.position();
        var end = data.limit();
        while (index < end) {
            var header = data.get(index) & 0xff;
            types.add((header >> 3) & 0x0f);
            index += (header & 0x04) != 0 ? 2 : 1;
            if ((header & 0x02) == 0) {
                break;
            }
            long size = 0;
            for (var shift = 0; index < end; shift += 7) {
                var b = data.get(index++) & 0xff;
                size |= (long) (b & 0x7f) << shift;
                if ((b & 0x80) == 0) {
                    break;
                }
            }
            index += (int) size;
        }
        return types;
    }

    /// Receives `count` text messages, or as many as arrive within the timeout.
    private static Set<String> receiveTexts(DataChannel channel, int count) throws Exception {
        var texts = new HashSet<String>();
        var deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (texts.size() < count && System.nanoTime() < deadline) {
            var message = channel.receive(Duration.ofMillis(500));
            if (message.isPresent() && message.get() instanceof DataChannelMessage.Text(var text)) {
                texts.add(text);
            }
        }
        return texts;
    }

    /// {@return `sdp` without its UDP candidates}
    static String onlyTcpCandidates(String sdp) {
        return sdp.lines().filter(line -> !line.startsWith("a=candidate:")
                        || !line.split(" ")[2].equalsIgnoreCase("udp"))
                .collect(Collectors.joining("\r\n", "", "\r\n"));
    }

    /// {@return the first `a=ice-ufrag` line of `sdp`}
    static String ufrag(String sdp) {
        return firstLine(sdp, "a=ice-ufrag:");
    }

    /// {@return the first `a=fingerprint` line of `sdp`}
    static String fingerprint(String sdp) {
        return firstLine(sdp, "a=fingerprint:");
    }

    private static String firstLine(String sdp, String prefix) {
        return sdp.lines().filter(line -> line.startsWith(prefix)).findFirst()
                .orElseThrow(() -> new AssertionError("no " + prefix + " in\n" + sdp));
    }

    /// {@return `replacement` with the origin line of `original` and the next session version, so it reads as a
    /// re-offer of the same session}
    static String asReoffer(String original, String replacement) {
        var origin = firstLine(original, "o=").split(" ");
        var version = Long.parseLong(origin[2]) + 1;
        var rewritten = String.join(" ", origin[0], origin[1], Long.toString(version),
                String.join(" ", List.of(origin).subList(3, origin.length)));
        Function<String, String> rewrite = line -> line.startsWith("o=") ? rewritten : line;
        return replacement.lines().map(rewrite).collect(Collectors.joining("\r\n", "", "\r\n"));
    }
}
