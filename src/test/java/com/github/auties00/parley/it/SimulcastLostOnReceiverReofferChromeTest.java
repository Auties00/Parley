package com.github.auties00.parley.it;

import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.peer.Configuration;
import com.github.auties00.parley.peer.JsepDescription;
import com.github.auties00.parley.peer.RemoteTrackMode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static com.github.auties00.parley.it.BrowserPage.js;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Chrome publishes three simulcast layers to Parley in `RAW_PACKETS` mode (an SFU), which then makes an offer of its
/// own, as an SFU does to add the tracks it forwards. The re-offer keeps the `a=rid ... recv` lines and the
/// `a=simulcast:recv` of the section it receives the layers on, so Chrome keeps its three layers active.
@Tag("chrome")
@Timeout(value = 180, unit = TimeUnit.SECONDS)
@DisplayName("Chrome's simulcast to a Parley receiver that re-offers")
class SimulcastLostOnReceiverReofferChromeTest {
    /// {@return how many packets of each rid the first receiver delivers, until three rids reach 20 packets or 20 s pass}
    private static Map<String, Integer> packetsPerRid(ParleyPeer parley) throws InterruptedException {
        var track = parley.pc.getTransceivers().getFirst().receiver().track();
        var perRid = new HashMap<String, Integer>();
        var deadline = System.nanoTime() + Duration.ofSeconds(20).toNanos();
        try (var packets = track.packets()) {
            while (perRid.values().stream().filter(count -> count >= 20).count() < 3 && System.nanoTime() < deadline) {
                packets.next(Duration.ofMillis(500))
                        .ifPresent(packet -> perRid.merge(packet.rid().orElse("?"), 1, Integer::sum));
            }
        }
        return perRid;
    }

    private static Set<String> layers(Map<String, Integer> perRid) {
        return perRid.entrySet().stream().filter(entry -> entry.getValue() >= 20).map(Map.Entry::getKey)
                .collect(Collectors.toSet());
    }

    @Test
    @DisplayName("Chrome keeps sending its three layers after Parley's re-offer")
    void reoffer() throws Exception {
        var browser = new Browser.Chrome();
        var executable = browser.executable();
        InteropRequirement.require(executable.isPresent(), "no chrome: set parley.chrome or PARLEY_CHROME");
        try (var page = BrowserPage.open(browser, executable.get(), Browser.LaunchOptions.DEFAULT, false);
             var parley = ParleyPeer.create(Configuration.builder().tcpCandidates(false)
                     .remoteTrackMode(RemoteTrackMode.RAW_PACKETS).build())) {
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
            var receiver = parley.pc.getTransceivers().getFirst().receiver();
            assertEquals(Set.of("q", "h", "f"), layers(packetsPerRid(parley)), "the layers before the re-offer");

            // the SFU adds an audio track it forwards, which takes a negotiation it offers
            parley.pc.addTransceiver(MediaKind.AUDIO);
            var reoffer = parley.offer();
            page.run("await ctx.pc.setRemoteDescription({type: 'offer', sdp: %s});".formatted(js(reoffer)));
            page.run("await ctx.pc.setLocalDescription(); await ctx.gathered();");
            parley.accept(page.run("return ctx.pc.localDescription.sdp;"));
            Thread.sleep(2000);

            // Chrome's bandwidth estimate decides how much of each active layer it sends, so the test reads which
            // layers it keeps active rather than counting the packets of each
            var active = Set.of(page.run("""
                    return (await ctx.stats()).filter(s => s.type === 'outbound-rtp' && s.kind === 'video' && s.active)
                        .map(s => s.rid).join(',');
                    """).split(","));
            var simulcastLines = reoffer.lines().filter(line -> line.startsWith("a=rid") || line.startsWith("a=simulcast"))
                    .toList();
            assertEquals(Set.of("q", "h", "f"), active, "the layers Chrome keeps active after Parley's re-offer, "
                    + "which carried " + simulcastLines);
            assertEquals(Set.of("q", "h", "f"), Set.copyOf(receiver.rids()), "the layers Parley receives after its "
                    + "re-offer");
        }
    }
}
