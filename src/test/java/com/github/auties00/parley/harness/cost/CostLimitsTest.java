package com.github.auties00.parley.harness.cost;

import com.github.auties00.parley.event.EventCostWorkloads;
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

    /// The most one redundant block of a RED packet may cost, in ordinary packets, with the slack of the growth rule:
    /// RFC 2198 section 3 makes each block the encoding of an earlier packet, so placing it may cost what receiving a
    /// packet does, never more.
    private static final double RED_BLOCK_CEILING = CostCheck.SLACK;
    private static final String RED_CEILING_SOURCE = "RFC 2198 section 3: each redundant block is an earlier packet's "
            + "encoding, so a packet of k blocks costs at most k ordinary packets";
    /// The blocks of the RED packets whose distance grows ([RtpCostWorkloads]).
    private static final int RED_BLOCKS = 288;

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
                        "createOffer"),
                // 4 to 64 header extensions: within the 255 ids of RFC 8285 section 4.1.2 with extmap-allow-mixed
                CostCase.of("extmaps", PeerCostWorkloads.Extmaps.class, 4, ANSWER),
                // the same extensions at the session level, taken by each of 32 sections
                CostCase.of("session-extmaps", PeerCostWorkloads.SessionExtmaps.class, 4, ANSWER),
                // 2 to 32 simulcast streams, past the 8 layers a section is received as
                CostCase.of("rids", PeerCostWorkloads.Rids.class, 2, ANSWER),
                CostCase.of("stats-sources", PeerCostWorkloads.StatsSources.class, 16, "getStats")));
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
                CostCase.of("red-blocks", RtpCostWorkloads.RedBlocks.class, 18, "ordinary", "receive")
                        .withCeilingPerSize("receive", "ordinary", RED_BLOCK_CEILING, RED_CEILING_SOURCE)
                        .withAllocationCeilingPerSize("receive", "ordinary", RED_BLOCK_CEILING, RED_CEILING_SOURCE),
                // 500 to 8000 past the newest packet: past the 288 blocks' reach, so every block's place lies beyond
                // the packets taken, at every size
                CostCase.of("red-distance", RtpCostWorkloads.RedDistance.class, 500, "ordinary", "receive")
                        .withCeiling("receive", "ordinary", RED_BLOCK_CEILING * RED_BLOCKS, RED_CEILING_SOURCE)
                        .withAllocationCeiling("receive", "ordinary", RED_BLOCK_CEILING * RED_BLOCKS,
                                RED_CEILING_SOURCE),
                // 3000 to 48000 past the newest packet: the jump past the newest packet taken is the size plus 2, from
                // 3002 to 48002, past the 3000 of RFC 3550 appendix A.1 (MAX_DROPOUT) and short of the 65436 past
                // which a jump reads as a reordering (MAX_MISORDER), so at every size the packet after the jump
                // restarts the sequence. Under 3000 the case cannot keep three sizes alike: below 288 the blocks'
                // places reach back to packets the stream took, and the smallest size does less work
                CostCase.of("red-after-dropout", RtpCostWorkloads.RedAfterDropout.class, 3000, "ordinary", "receive")
                        .withCeiling("receive", "ordinary", RED_BLOCK_CEILING * RED_BLOCKS, RED_CEILING_SOURCE)
                        .withAllocationCeiling("receive", "ordinary", RED_BLOCK_CEILING * RED_BLOCKS,
                                RED_CEILING_SOURCE),
                // 250 to 4000 packets through the receive path, after a history of 3000
                CostCase.of("rtp-received", RtpCostWorkloads.Received.class, 250, "receive")));
    }

    @TestFactory
    @DisplayName("decoding and encoding STUN messages")
    Stream<DynamicNode> stun() {
        return CostCheck.of("cost-stun", List.of(
                // 500 to 8000 attributes of eight bytes: 64,000 bytes at the largest, under the 65,535 the 16-bit
                // message length allows (RFC 8489 section 5)
                new CostCase("stun-attributes", com.github.auties00.parley.stun.StunCostWorkloads.Attributes.class,
                        new int[]{500, 2000, 8000}, List.of("decode", "encode"))));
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
    @DisplayName("queueing and reading events")
    Stream<DynamicNode> events() {
        return CostCheck.of("cost-events", List.of(
                // one regime per case, since a step that crosses the bound of 1,024 undelivered events changes its
                // cost per event without changing its order: 256 and 1024 events within the bound (below 256 the
                // queue's first growth of its array is most of the cost), and 256 to 4096 more events on a stream
                // that already holds 1,024, where every one drops the oldest
                new CostCase("queued-events-within", EventCostWorkloads.Queued.class, new int[]{256, 1024},
                        List.of("publish", "drain")),
                CostCase.of("queued-events-saturated", EventCostWorkloads.Saturated.class, 256, "publish", "drain")));
    }

    @TestFactory
    @DisplayName("assembling a flood of undecodable video frames")
    Stream<DynamicNode> jitter() {
        return CostCheck.of("cost-jitter", List.of(
                // 25,000, 100,000 and 400,000 packets: the two sliding-window compactions of the flood start near 4,100
                // packets and cost a constant 3 copies per packet after, so a smaller first size measures their
                // onset, not growth (the owner's decision of 2027-01-02 on NEW-cost-3)
                CostCase.of("undecodable-flood", JitterCostWorkloads.UndecodableFlood.class, 25_000, "insert")));
    }
}
