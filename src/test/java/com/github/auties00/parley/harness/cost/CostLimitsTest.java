package com.github.auties00.parley.harness.cost;

import com.github.auties00.parley.jitter.JitterCostWorkloads;
import com.github.auties00.parley.payload.PayloadCostWorkloads;
import com.github.auties00.parley.peer.PeerCostWorkloads;
import com.github.auties00.parley.rtp.session.RtpCostWorkloads;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.util.List;
import java.util.stream.Stream;

/// The deterministic cost limits of the library: every size-driven input at n, 4n and 16n, judged by the rule of
/// [CostCheck] on the work and the allocation of each step. No figure here is a clock reading, so none depends on the
/// host.
@Tag("cost")
@DisplayName("Cost: work and allocation grow at most linearly in the input")
class CostLimitsTest {
    private static final String[] ANSWER = {"setRemoteDescription", "createAnswer", "setLocalDescription"};

    @TestFactory
    @DisplayName("applying and answering remote descriptions, and offering")
    Stream<DynamicNode> peer() {
        return CostCheck.of("cost-peer", List.of(
                // up to 1024 sections, the bound the README documents for a description
                CostCase.of("bundled-sections", PeerCostWorkloads.BundledSections.class, 64, ANSWER),
                CostCase.of("tagged-sections", PeerCostWorkloads.TaggedSections.class, 64, ANSWER),
                CostCase.of("session-level-lines", PeerCostWorkloads.SessionLevelLines.class, 64, ANSWER),
                CostCase.of("section-level-lines", PeerCostWorkloads.SectionLevelLines.class, 64, ANSWER),
                // 2 to 32 codecs per section: the dynamic payload types 96 to 127 (RFC 3551 section 3)
                CostCase.of("codecs", PeerCostWorkloads.Codecs.class, 2, ANSWER),
                CostCase.of("ssrcs", PeerCostWorkloads.Ssrcs.class, 16, ANSWER),
                CostCase.of("candidates", PeerCostWorkloads.Candidates.class, 64, ANSWER),
                CostCase.of("local-offer", PeerCostWorkloads.LocalOffer.class, 64, "addTransceivers", "createOffer",
                        "setLocalDescription"),
                CostCase.of("negotiation", PeerCostWorkloads.Negotiation.class, 64, "offererCreateOffer",
                        "offererSetLocal", "answererSetRemote", "answererCreateAnswer", "answererSetLocal",
                        "offererSetRemote"),
                CostCase.of("data-channels", PeerCostWorkloads.DataChannels.class, 16, "createDataChannels",
                        "createOffer")));
    }

    @TestFactory
    @DisplayName("parsing, encoding and reading session descriptions")
    Stream<DynamicNode> sdp() {
        return CostCheck.of("cost-sdp", List.of(
                CostCase.of("sdp-sections", SdpCostWorkloads.Sections.class, 64, "parse", "encode",
                        "typedAttributes"),
                CostCase.of("sdp-section-attributes", SdpCostWorkloads.SectionAttributes.class, 256, "parse",
                        "encode", "typedAttributes"),
                CostCase.of("sdp-session-attributes", SdpCostWorkloads.SessionAttributes.class, 256, "parse",
                        "encode", "typedAttributes")));
    }

    @TestFactory
    @DisplayName("receiving hostile RED packets")
    Stream<DynamicNode> rtp() {
        return CostCheck.of("cost-rtp", List.of(
                // 18 to 288 blocks: 288 of four bytes is the most that fit a 1200-byte packet
                CostCase.of("red-blocks", RtpCostWorkloads.RedBlocks.class, 18, "receive"),
                // 500 to 8000 past the newest packet: past the 288 blocks' reach, so every block's place lies beyond
                // the packets taken, at every size
                CostCase.of("red-distance", RtpCostWorkloads.RedDistance.class, 500, "receive"),
                CostCase.of("red-after-dropout", RtpCostWorkloads.RedAfterDropout.class, 500, "receive")));
    }

    @TestFactory
    @DisplayName("building and packetizing flooded access units, and de-interleaving H.265")
    Stream<DynamicNode> payload() {
        return CostCheck.of("cost-payload", List.of(
                CostCase.of("h264-flood", PayloadCostWorkloads.H264Flood.class, 12_500, "frame"),
                CostCase.of("h265-flood", PayloadCostWorkloads.H265Flood.class, 12_500, "frame"),
                CostCase.of("h264-packetize", PayloadCostWorkloads.H264Packetize.class, 12_500, "packetize"),
                // up to 32,000 units, under 32,767, the largest sprop-depack-buf-nalus of RFC 7798 section 7.1
                CostCase.of("h265-deinterleave", PayloadCostWorkloads.H265Deinterleave.class, 2000, "packets",
                        "losses")));
    }

    @TestFactory
    @DisplayName("assembling a flood of undecodable video frames")
    Stream<DynamicNode> jitter() {
        return CostCheck.of("cost-jitter", List.of(
                CostCase.of("undecodable-flood", JitterCostWorkloads.UndecodableFlood.class, 2500, "insert")));
    }
}
