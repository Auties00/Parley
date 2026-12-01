package com.github.auties00.parley.peer;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.DecodeTargetIndication;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.FrameDependencyTemplate;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The SFU rewrite of AV1 dependency descriptors across source switches: continuous frame numbers, non-overlapping
/// template ids, the structure re-sent with the active decode targets on the switch, and the drops that keep a
/// receiver from reading a descriptor against the wrong structure.
@DisplayName("dependency descriptor rewriter")
class DependencyDescriptorRewriterTest {
    /// One template, one decode target: L1T1.
    static final TemplateStructure L1T1 = new TemplateStructure(0, 1, List.of(
            new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.SWITCH), List.of(), List.of())),
            0, List.of(), List.of());

    /// Three temporal layers, three decode targets: L1T3, at template id offset 5.
    static final TemplateStructure L1T3 = new TemplateStructure(5, 3, List.of(
            new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.SWITCH, DecodeTargetIndication.SWITCH,
                    DecodeTargetIndication.SWITCH), List.of(), List.of()),
            new FrameDependencyTemplate(0, 1, List.of(DecodeTargetIndication.NOT_PRESENT,
                    DecodeTargetIndication.DISCARDABLE, DecodeTargetIndication.REQUIRED), List.of(1), List.of()),
            new FrameDependencyTemplate(0, 2, List.of(DecodeTargetIndication.NOT_PRESENT,
                    DecodeTargetIndication.NOT_PRESENT, DecodeTargetIndication.DISCARDABLE), List.of(1), List.of())),
            0, List.of(), List.of());

    /// {@return the encoded descriptor of a frame using template `index` of `structure`}
    static ByteBuffer descriptor(TemplateStructure structure, int index, int frame, boolean attach,
                                 OptionalLong active) {
        var plain = DependencyDescriptor.fromTemplate(structure, index, true, true, frame, attach);
        var withActive = new DependencyDescriptor(plain.startOfFrame(), plain.endOfFrame(), plain.templateId(),
                plain.frameNumber(), plain.structure(), active, plain.spatialId(), plain.temporalId(),
                plain.decodeTargetIndications(), plain.frameDependencies(), plain.chainDiffs());
        var buffer = ByteBuffer.allocate(withActive.encodedLength(structure));
        withActive.writeTo(buffer, structure);
        return buffer.flip();
    }

    /// {@return the descriptor the rewriter sends, read as the subscriber reads it against its latest structure}
    static DependencyDescriptor sent(DependencyDescriptorRewriter rewriter, long ssrc, ByteBuffer value,
                                     TemplateStructure[] latest) throws RtpFormatException {
        var outcome = assertInstanceOf(DependencyDescriptorRewriter.Outcome.Send.class, rewriter.rewrite(ssrc, value));
        var parsed = latest[0] == null ? DependencyDescriptor.parse(outcome.value())
                : DependencyDescriptor.parse(outcome.value(), latest[0]);
        parsed.structure().ifPresent(structure -> latest[0] = structure);
        return parsed;
    }

    @Test
    @DisplayName("continues frame numbers and moves template ids when the source switches, re-sending the structure")
    void switchSources() throws RtpFormatException {
        var rewriter = new DependencyDescriptorRewriter();
        var latest = new TemplateStructure[1];
        var frames = new ArrayList<Integer>();
        for (var frame = 500; frame < 505; frame++) {
            var sent = sent(rewriter, 1, descriptor(L1T1, 0, frame, frame == 500, OptionalLong.empty()), latest);
            frames.add(sent.frameNumber());
            assertEquals(frame == 500, sent.structure().isPresent());
        }
        assertEquals(List.of(500, 501, 502, 503, 504), frames, "the first source keeps its own numbering");
        var first = sent(rewriter, 2, descriptor(L1T3, 0, 40_000, true, OptionalLong.empty()), latest);
        assertEquals(505, first.frameNumber());
        assertEquals(1, first.structure().orElseThrow().templateIdOffset(),
                "the new structure's ids follow the previous structure's");
        assertEquals(1, first.templateId());
        var second = sent(rewriter, 2, descriptor(L1T3, 2, 40_001, false, OptionalLong.empty()), latest);
        assertEquals(506, second.frameNumber());
        assertEquals(3, second.templateId());
        assertEquals(2, second.temporalId(), "the subscriber resolves the template to the same layer");
        assertEquals(List.of(1), second.frameDependencies());
        var back = sent(rewriter, 1, descriptor(L1T1, 0, 505, false, OptionalLong.empty()), latest);
        assertEquals(507, back.frameNumber());
        assertEquals(4, back.structure().orElseThrow().templateIdOffset(),
                "switching back attaches the remembered structure at fresh ids");
    }

    @Test
    @DisplayName("re-attaches the structure with the source's active decode targets when the switch frame lacks it")
    void injectedStructure() throws RtpFormatException {
        var rewriter = new DependencyDescriptorRewriter();
        var latest = new TemplateStructure[1];
        sent(rewriter, 1, descriptor(L1T3, 0, 10, true, OptionalLong.empty()), latest);
        sent(rewriter, 1, descriptor(L1T3, 1, 11, false, OptionalLong.of(0b011)), latest);
        sent(rewriter, 2, descriptor(L1T1, 0, 7, true, OptionalLong.empty()), latest);
        var back = sent(rewriter, 1, descriptor(L1T3, 0, 20, false, OptionalLong.empty()), latest);
        assertTrue(back.structure().isPresent());
        assertEquals(OptionalLong.of(0b011), back.activeDecodeTargets(),
                "the subscriber learns which decode targets the source still produces");
    }

    @Test
    @DisplayName("drops packets it cannot read and asks for a key frame once")
    void unknownStructure() {
        var rewriter = new DependencyDescriptorRewriter();
        var value = descriptor(L1T1, 0, 3, false, OptionalLong.empty());
        assertEquals(new DependencyDescriptorRewriter.Outcome.Drop(true), rewriter.rewrite(9, value));
        assertEquals(new DependencyDescriptorRewriter.Outcome.Drop(false), rewriter.rewrite(9, value.rewind()));
        assertEquals(new DependencyDescriptorRewriter.Outcome.Drop(false),
                rewriter.rewrite(9, ByteBuffer.wrap(new byte[]{1})), "a malformed value is dropped too");
        assertInstanceOf(DependencyDescriptorRewriter.Outcome.Send.class,
                rewriter.rewrite(9, descriptor(L1T1, 0, 4, true, OptionalLong.empty())));
    }

    @Test
    @DisplayName("asks for a key frame once when a known source switches to a structure the rewriter missed")
    void missedStructure() {
        var rewriter = new DependencyDescriptorRewriter();
        rewriter.rewrite(1, descriptor(L1T1, 0, 10, true, OptionalLong.empty()));
        var unseen = descriptor(L1T3, 2, 11, false, OptionalLong.empty());
        assertEquals(new DependencyDescriptorRewriter.Outcome.Drop(true), rewriter.rewrite(1, unseen));
        assertEquals(new DependencyDescriptorRewriter.Outcome.Drop(false), rewriter.rewrite(1, unseen.rewind()));
        assertInstanceOf(DependencyDescriptorRewriter.Outcome.Send.class,
                rewriter.rewrite(1, descriptor(L1T3, 0, 12, true, OptionalLong.empty())));
        assertEquals(new DependencyDescriptorRewriter.Outcome.Drop(true),
                rewriter.rewrite(1, ByteBuffer.wrap(new byte[]{1})), "a new structure re-arms the request");
    }

    @Test
    @DisplayName("drops frames of the new source older than the one the switch started on")
    void olderFrames() throws RtpFormatException {
        var rewriter = new DependencyDescriptorRewriter();
        var latest = new TemplateStructure[1];
        sent(rewriter, 1, descriptor(L1T1, 0, 100, true, OptionalLong.empty()), latest);
        sent(rewriter, 2, descriptor(L1T1, 0, 900, true, OptionalLong.empty()), latest);
        assertEquals(new DependencyDescriptorRewriter.Outcome.Drop(false),
                rewriter.rewrite(2, descriptor(L1T1, 0, 899, false, OptionalLong.empty())));
        assertEquals(102, sent(rewriter, 2, descriptor(L1T1, 0, 901, false, OptionalLong.empty()), latest)
                .frameNumber());
    }

    @Test
    @DisplayName("keeps frame numbers continuous across the 16-bit wrap of either side")
    void wrap() throws RtpFormatException {
        var rewriter = new DependencyDescriptorRewriter();
        var latest = new TemplateStructure[1];
        var numbers = new ArrayList<Integer>();
        numbers.add(sent(rewriter, 1, descriptor(L1T1, 0, 65_534, true, OptionalLong.empty()), latest).frameNumber());
        numbers.add(sent(rewriter, 1, descriptor(L1T1, 0, 65_535, false, OptionalLong.empty()), latest).frameNumber());
        numbers.add(sent(rewriter, 2, descriptor(L1T1, 0, 12, true, OptionalLong.empty()), latest).frameNumber());
        numbers.add(sent(rewriter, 2, descriptor(L1T1, 0, 13, false, OptionalLong.empty()), latest).frameNumber());
        assertEquals(List.of(65_534, 65_535, 0, 1), numbers);
    }

    @Test
    @DisplayName("survives random switches with every output frame number one more than the last new frame")
    void randomSwitches() throws RtpFormatException {
        var random = FuzzInputs.random(7);
        var rewriter = new DependencyDescriptorRewriter();
        var latest = new TemplateStructure[1];
        var next = new int[]{random.nextInt(65_536), random.nextInt(65_536), random.nextInt(65_536)};
        var expected = -1;
        long current = -1;
        for (var step = 0; step < FuzzInputs.iterations(2000); step++) {
            var ssrc = random.nextInt(10) == 0 ? random.nextInt(3) : current < 0 ? 0 : current;
            var switching = ssrc != current;
            var structure = ssrc == 1 ? L1T3 : L1T1;
            var frame = next[(int) ssrc];
            next[(int) ssrc] = (frame + 1) % 65_536;
            var sent = sent(rewriter, ssrc, descriptor(structure, 0, frame, switching || random.nextInt(30) == 0,
                    OptionalLong.empty()), latest);
            if (expected >= 0) {
                assertEquals(expected, sent.frameNumber(), "step " + step);
            }
            if (switching) {
                assertTrue(sent.structure().isPresent(), "a switch attaches the structure");
            }
            expected = (sent.frameNumber() + 1) % 65_536;
            current = ssrc;
            assertEquals(Optional.of(structure.templates()).map(List::size).orElseThrow(),
                    latest[0].templates().size());
        }
    }

    @Test
    @DisplayName("gives every subscriber of a shared parse what its own parse gives, a late one without the structure too")
    void sharedParse() throws RtpFormatException {
        var shared = new DependencyDescriptorRewriter[]{new DependencyDescriptorRewriter(),
                new DependencyDescriptorRewriter(), new DependencyDescriptorRewriter()};
        var own = new DependencyDescriptorRewriter[]{new DependencyDescriptorRewriter(),
                new DependencyDescriptorRewriter(), new DependencyDescriptorRewriter()};
        for (var frame = 0; frame < 12; frame++) {
            var value = descriptor(L1T3, frame % 3, 100 + frame, frame == 0 || frame == 9, OptionalLong.empty());
            var parse = new DependencyDescriptorParse();
            // the third subscriber joins after the first structure, so it reads frames 3 to 8 without one
            var subscribers = frame < 3 ? 2 : 3;
            for (var index = 0; index < subscribers; index++) {
                var expected = own[index].rewrite(1, value.duplicate());
                var actual = shared[index].rewrite(1, value.duplicate(), parse);
                switch (expected) {
                    case DependencyDescriptorRewriter.Outcome.Send(var bytes) -> assertEquals(bytes,
                            assertInstanceOf(DependencyDescriptorRewriter.Outcome.Send.class, actual).value(),
                            "frame " + frame + ", subscriber " + index);
                    case DependencyDescriptorRewriter.Outcome.Drop drop -> assertEquals(drop, actual,
                            "frame " + frame + ", subscriber " + index);
                }
            }
        }
    }

    @Test
    @DisplayName("parses a descriptor once for the subscribers that know the same structure instance")
    void parseOnce() throws RtpFormatException {
        var parse = new DependencyDescriptorParse();
        var value = descriptor(L1T3, 2, 7, false, OptionalLong.empty());
        var first = parse.parse(value.duplicate(), L1T3);
        assertTrue(first == parse.parse(value.duplicate(), L1T3), "the same structure reuses the parse");
        var keyed = new DependencyDescriptorParse();
        var key = descriptor(L1T3, 0, 6, true, OptionalLong.empty());
        assertTrue(keyed.parse(key.duplicate(), null) == keyed.parse(key.duplicate(), null));
    }
}
