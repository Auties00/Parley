package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.LocalTrack;
import com.github.auties00.parley.peer.TransceiverDirection;
import com.github.auties00.parley.peer.TransceiverInit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static com.github.auties00.parley.it.BrowserPage.js;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Captures the session descriptions of real browsers as fixtures of the SDP harness, into the directory the system
/// property `parley.sdpCaptures` names (normally `src/test/resources/com/github/auties00/parley/harness/sdp/captured`),
/// through [SdpCaptures], which replaces the machine's addresses. Skipped unless that property and a browser
/// (`parley.chrome`, `parley.firefox`) are set; a browser that lacks an API a scenario needs skips that scenario by
/// name.
///
/// The scenarios are the shapes of description the interop suite exchanges: offers with audio, video and data, each
/// alone, receive-only, simulcast, two streams of each kind, every header extension and H.264 first, the bundle
/// policies, host candidates behind mDNS names, an ICE restart and a stopped transceiver in a re-offer, the answer to
/// another browser and the answer to Parley's offer. Running a browser's interop suite with the property set adds
/// every description of every `BrowserInterop` scenario. CI captures them the same way on its Chrome for Testing and
/// Firefox: `mvn test -Pinterop -Dgroups=fixtures -Dtest=SdpCaptureTest -Dparley.sdpCaptures=<dir>` with
/// `PARLEY_CHROME` and `PARLEY_FIREFOX` set, then the captures are reviewed and committed.
@Tag("fixtures")
@DisplayName("SDP captures")
class SdpCaptureTest {
    /// One browser-side scenario.
    ///
    /// @param name   the scenario name, which names the capture files
    /// @param mdns   whether the browser hides its host candidates behind mDNS names
    /// @param script the page script, which returns one description; `null` for the scenario run from Java
    record Scenario(String name, boolean mdns, String script) {
        @Override
        public String toString() {
            return name;
        }
    }

    private static final String MEDIA = """
            const media = await ctx.media();
            for (const track of media.getTracks()) pc.addTrack(track, media);
            """;

    static List<Scenario> scenarios() {
        var list = new ArrayList<Scenario>();
        list.add(new Scenario("offer-audio-video-data", false, """
                const pc = ctx.create();
                %s
                ctx.setupChannel(pc.createDataChannel('chat'));
                return await ctx.offer(pc);
                """.formatted(MEDIA)));
        list.add(new Scenario("offer-audio", false, """
                const pc = ctx.create();
                const media = await ctx.media({audio: true});
                for (const track of media.getTracks()) pc.addTrack(track, media);
                return await ctx.offer(pc);
                """));
        list.add(new Scenario("offer-data", false, """
                const pc = ctx.create();
                ctx.setupChannel(pc.createDataChannel('chat', {ordered: false, maxRetransmits: 0}));
                return await ctx.offer(pc);
                """));
        list.add(new Scenario("offer-recvonly", false, """
                const pc = ctx.create();
                pc.addTransceiver('audio', {direction: 'recvonly'});
                pc.addTransceiver('video', {direction: 'recvonly'});
                return await ctx.offer(pc);
                """));
        list.add(new Scenario("offer-simulcast", false, """
                const pc = ctx.create();
                const media = await ctx.media({video: {width: 640, height: 480}});
                pc.addTransceiver(media.getVideoTracks()[0], {streams: [media], sendEncodings: [
                    {rid: 'q', scaleResolutionDownBy: 4}, {rid: 'h', scaleResolutionDownBy: 2}, {rid: 'f'}]});
                return await ctx.offer(pc);
                """));
        list.add(new Scenario("offer-two-streams", false, """
                const pc = ctx.create();
                for (let i = 0; i < 2; i++) {
                  const media = await ctx.media();
                  for (const track of media.getTracks()) pc.addTrack(track, media);
                }
                return await ctx.offer(pc);
                """));
        list.add(new Scenario("offer-header-extensions", false, """
                const pc = ctx.create();
                %s
                for (const transceiver of pc.getTransceivers()) {
                  if (!transceiver.getHeaderExtensionsToNegotiate) return 'unsupported: setHeaderExtensionsToNegotiate';
                  transceiver.setHeaderExtensionsToNegotiate(transceiver.getHeaderExtensionsToNegotiate()
                      .map(extension => ({...extension, direction: 'sendrecv'})));
                }
                return await ctx.offer(pc);
                """.formatted(MEDIA)));
        list.add(new Scenario("offer-h264-first", false, """
                const pc = ctx.create();
                %s
                const video = pc.getTransceivers().find(t => t.receiver.track.kind === 'video');
                if (!video.setCodecPreferences) return 'unsupported: setCodecPreferences';
                const codecs = RTCRtpReceiver.getCapabilities('video').codecs;
                const h264 = codecs.filter(c => c.mimeType.toLowerCase() === 'video/h264');
                if (h264.length === 0) return 'unsupported: no H.264';
                video.setCodecPreferences([...h264, ...codecs.filter(c => !h264.includes(c))]);
                return await ctx.offer(pc);
                """.formatted(MEDIA)));
        list.add(new Scenario("offer-max-compat", false, """
                const pc = ctx.create({bundlePolicy: 'max-compat'});
                %s
                ctx.setupChannel(pc.createDataChannel('chat'));
                return await ctx.offer(pc);
                """.formatted(MEDIA)));
        list.add(new Scenario("offer-max-bundle", false, """
                const pc = ctx.create({bundlePolicy: 'max-bundle', rtcpMuxPolicy: 'require'});
                %s
                ctx.setupChannel(pc.createDataChannel('chat'));
                return await ctx.offer(pc);
                """.formatted(MEDIA)));
        list.add(new Scenario("offer-mdns", true, """
                const pc = ctx.create();
                %s
                return await ctx.offer(pc, 20000);
                """.formatted(MEDIA)));
        // a browser answering a browser, kept for the re-offers that follow
        list.add(new Scenario("answer-to-browser", false, """
                const pc = ctx.create();
                %s
                ctx.setupChannel(pc.createDataChannel('chat'));
                const offer = await ctx.offer(pc);
                const other = new RTCPeerConnection();
                ctx.other = other;
                const theirs = await ctx.media();
                await other.setRemoteDescription({type: 'offer', sdp: offer});
                for (const track of theirs.getTracks()) other.addTrack(track, theirs);
                await other.setLocalDescription(await other.createAnswer());
                await ctx.gathered(other);
                await pc.setRemoteDescription(other.localDescription);
                return other.localDescription.sdp;
                """.formatted(MEDIA)));
        list.add(new Scenario("reoffer-ice-restart", false, """
                const pc = ctx.pc;
                await pc.setLocalDescription(await pc.createOffer({iceRestart: true}));
                await ctx.gathered(pc);
                const sdp = pc.localDescription.sdp;
                await ctx.other.setRemoteDescription(pc.localDescription);
                await ctx.other.setLocalDescription(await ctx.other.createAnswer());
                await pc.setRemoteDescription(ctx.other.localDescription);
                return sdp;
                """));
        list.add(new Scenario("reoffer-stopped-transceiver", false, """
                const pc = ctx.pc;
                const video = pc.getTransceivers().find(t => t.receiver.track.kind === 'video');
                video.stop();
                return await ctx.offer(pc);
                """));
        list.add(new Scenario("answer-to-parley", false, null));
        return List.copyOf(list);
    }

    static Stream<org.junit.jupiter.params.provider.Arguments> cases() {
        var cases = new ArrayList<org.junit.jupiter.params.provider.Arguments>();
        for (var browser : List.<Browser>of(new Browser.Chrome(), new Browser.Firefox())) {
            cases.add(org.junit.jupiter.params.provider.Arguments.of(browser.name(), browser));
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    @DisplayName("captures the descriptions of every scenario")
    void capture(String name, Browser browser) throws Exception {
        var output = SdpCaptures.directory();
        var executable = browser.executable();
        assumeTrue(output.isPresent(), "set " + SdpCaptures.PROPERTY);
        assumeTrue(executable.isPresent(), "set parley." + name + " or PARLEY_" + name.toUpperCase());
        Files.createDirectories(output.get());
        var skipped = new ArrayList<String>();
        var captured = 0;
        for (var mdns : List.of(false, true)) {
            var options = new Browser.LaunchOptions(Optional.empty(), false, mdns);
            // a browser that hides its host addresses is launched without fake devices, so the page draws its media
            try (var page = BrowserPage.open(browser, executable.get(), options, mdns)) {
                for (var scenario : scenarios()) {
                    if (scenario.mdns() != mdns) {
                        continue;
                    }
                    SdpCaptures.scenario("SdpCaptureTest." + scenario.name());
                    String result;
                    if (scenario.script() == null) {
                        result = answerToParley(page);
                    } else {
                        result = page.run(scenario.script(), java.time.Duration.ofSeconds(60));
                    }
                    if (result.startsWith("unsupported: ")) {
                        skipped.add(scenario.name() + " (" + result + ")");
                    } else {
                        assertTrue(result.startsWith("v=0"), scenario.name() + " returned no description: " + result);
                        captured++;
                    }
                }
            }
        }
        System.out.println(name + ": captured " + captured + ", skipped " + skipped);
        assertTrue(captured > 0, name + " captured nothing");
    }

    /// {@return the browser's answer to an offer of Parley's with audio, video and a data channel}
    private static String answerToParley(BrowserPage page) throws Exception {
        try (var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false).build())) {
            parley.pc.addTransceiver(LocalTrack.audio("parley-audio"), TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.pc.addTransceiver(LocalTrack.video("parley-video"), TransceiverInit.of(TransceiverDirection.SENDRECV));
            parley.createDataChannel("chat", DataChannelInit.reliable());
            var offer = parley.offer();
            return page.run("""
                    ctx.create();
                    return await ctx.answer(%s, await ctx.media());
                    """.formatted(js(offer)));
        }
    }

    /// {@return the directory the fixtures are committed in, relative to the project}
    static Path committed() {
        return Path.of("src/test/resources/com/github/auties00/parley/harness/sdp/captured");
    }
}
