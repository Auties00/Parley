package com.github.auties00.parley.peer;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;

import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/// Rewrites the dependency descriptors of forwarded packets so that a subscriber sees one continuous stream while
/// the forwarded source changes, as when an SFU switches between simulcast layers or between publishers.
///
/// Each source numbers its frames and its templates on its own. The rewriter keeps one output numbering: frame
/// numbers continue modulo 2^16 from the last frame sent, template ids are moved to the output structure's
/// `template_id_offset`, and a new source's structure gets an offset that does not overlap the previous one, so a
/// receiver never reads a descriptor against the wrong templates. The first packet sent from a new source attaches
/// the template structure, together with the source's last active decode targets, even when the source attached
/// it on an earlier packet only. Frame and chain differences are relative and pass unchanged.
///
/// Not thread-safe: the [TransportBackend] forwarder calls it under its own lock.
///
/// @spec https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension RTP Payload Format For AV1, Appendix A: Dependency Descriptor RTP Header Extension
final class DependencyDescriptorRewriter {
    /// The number of frame numbers, 2^16.
    private static final int FRAME_NUMBERS = 1 << 16;
    /// The structures kept for sources other than the current one, so a switch back can attach theirs at once.
    private static final int MAX_REMEMBERED_SOURCES = 16;

    /// What to do with a forwarded packet.
    sealed interface Outcome {
        /// Send the packet with this descriptor value.
        ///
        /// @param value the rewritten descriptor, positioned at zero
        record Send(ByteBuffer value) implements Outcome {
        }

        /// Drop the packet.
        ///
        /// @param requestKeyFrame whether the source should send a key frame, because the rewriter cannot read its
        ///                        descriptors (its template structure is unknown or changed unseen); asked once until
        ///                        a structure arrives
        record Drop(boolean requestKeyFrame) implements Outcome {
        }
    }

    /// What the rewriter remembers of a source.
    ///
    /// @param structure           the latest structure the source attached
    /// @param activeDecodeTargets the source's last signaled active decode targets, or an empty optional for all
    private record Remembered(TemplateStructure structure, OptionalLong activeDecodeTargets) {
    }

    /// What each recently forwarded source signaled, by SSRC, least recently used first.
    private final Map<Long, Remembered> sources = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, Remembered> eldest) {
            return size() > MAX_REMEMBERED_SOURCES;
        }
    };
    /// The structure the subscriber was last sent, or an empty optional before the first.
    private Optional<TemplateStructure> output = Optional.empty();
    /// The newest output frame number sent, or `-1` before the first.
    private int lastOutputFrame = -1;
    /// The current source, or `-1` before the first.
    private long source = -1;
    /// The input frame number of the current source's first forwarded frame, or `-1` before it.
    private int firstInputFrame = -1;
    /// The difference from the current source's frame numbers to the output's, modulo 2^16.
    private int frameOffset;
    /// Whether the next packet sent must attach the output structure.
    private boolean attachPending = true;
    /// Whether a key frame was already requested for the missing structure of the current source.
    private boolean keyFrameRequested;

    /// Rewrites the descriptor of one packet of `ssrc`, the source the forwarder currently sends.
    ///
    /// @param ssrc  the SSRC of the forwarded packet
    /// @param value the descriptor as the source wrote it, between position and limit; not modified
    /// @return the descriptor to send, or a drop: the descriptor does not parse, its structure is unknown, or the
    ///         packet belongs to a frame of the new source older than the one the switch started on
    Outcome rewrite(long ssrc, ByteBuffer value) {
        return rewrite(ssrc, value, new DependencyDescriptorParse());
    }

    /// Rewrites the descriptor of one packet of `ssrc`, the source the forwarder currently sends, reading it through
    /// `parse`, which the forwarders of the other subscribers of the same packet share.
    ///
    /// @param ssrc  the SSRC of the forwarded packet
    /// @param value the descriptor as the source wrote it, between position and limit; not modified
    /// @param parse the parse of this packet's descriptor
    /// @return the descriptor to send, or a drop, as [#rewrite(long, ByteBuffer)] returns
    Outcome rewrite(long ssrc, ByteBuffer value, DependencyDescriptorParse parse) {
        Objects.requireNonNull(value, "value cannot be null");
        Objects.requireNonNull(parse, "parse cannot be null");
        if (ssrc != source) {
            switchTo(ssrc);
        }
        var remembered = sources.get(ssrc);
        var known = remembered == null ? Optional.<TemplateStructure>empty() : Optional.of(remembered.structure());
        DependencyDescriptor descriptor;
        try {
            descriptor = parse.parse(value, remembered == null ? null : remembered.structure());
        } catch (RtpFormatException | RuntimeException exception) {
            var request = !keyFrameRequested;
            keyFrameRequested = true;
            return new Outcome.Drop(request);
        }
        var input = descriptor.structure().or(() -> known).orElseThrow();
        if (descriptor.structure().isPresent()) {
            keyFrameRequested = false;
            sources.put(ssrc, new Remembered(input, descriptor.activeDecodeTargets()));
            useStructure(input);
        } else if (descriptor.activeDecodeTargets().isPresent()) {
            sources.put(ssrc, new Remembered(input, descriptor.activeDecodeTargets()));
        }
        var activeDecodeTargets = sources.get(ssrc).activeDecodeTargets();
        var inputFrame = descriptor.frameNumber();
        if (firstInputFrame < 0) {
            firstInputFrame = inputFrame;
            frameOffset = lastOutputFrame < 0 ? 0 : Math.floorMod(lastOutputFrame + 1 - inputFrame, FRAME_NUMBERS);
        } else if (Math.floorMod(inputFrame - firstInputFrame, FRAME_NUMBERS) >= FRAME_NUMBERS / 2) {
            return new Outcome.Drop(false);
        }
        var outputFrame = (inputFrame + frameOffset) % FRAME_NUMBERS;
        if (lastOutputFrame < 0 || Math.floorMod(outputFrame - lastOutputFrame, FRAME_NUMBERS) < FRAME_NUMBERS / 2) {
            lastOutputFrame = outputFrame;
        }
        var structure = output.orElseThrow();
        var templateIndex = input.indexOf(descriptor.templateId());
        var attach = attachPending || descriptor.structure().isPresent();
        var rewritten = new DependencyDescriptor(descriptor.startOfFrame(), descriptor.endOfFrame(),
                (structure.templateIdOffset() + templateIndex) % 64, outputFrame,
                attach ? Optional.of(structure) : Optional.empty(),
                attach && descriptor.structure().isEmpty() ? activeDecodeTargets : descriptor.activeDecodeTargets(),
                descriptor.spatialId(), descriptor.temporalId(), descriptor.decodeTargetIndications(),
                descriptor.frameDependencies(), descriptor.chainDiffs());
        attachPending = false;
        return new Outcome.Send(rewritten.encode(structure));
    }

    /// Starts forwarding another source: its first packet starts a new frame number run and attaches its structure.
    private void switchTo(long ssrc) {
        source = ssrc;
        firstInputFrame = -1;
        attachPending = true;
        keyFrameRequested = false;
        var known = sources.get(ssrc);
        if (known != null) {
            useStructure(known.structure());
        }
    }

    /// Makes `input`'s templates the output's: an equal structure keeps the output offset, another one takes the
    /// ids after the previous structure's, so the subscriber cannot confuse the two.
    private void useStructure(TemplateStructure input) {
        if (output.isPresent() && sameTemplates(output.get(), input)) {
            return;
        }
        var offset = output.map(previous -> (previous.templateIdOffset() + previous.templates().size()) % 64)
                .orElse(input.templateIdOffset());
        output = Optional.of(new TemplateStructure(offset, input.decodeTargetCount(), input.templates(),
                input.chainCount(), input.decodeTargetProtectedByChain(), input.resolutions()));
        attachPending = true;
    }

    /// {@return whether two structures differ only in their template id offset}
    private static boolean sameTemplates(TemplateStructure first, TemplateStructure second) {
        return first.decodeTargetCount() == second.decodeTargetCount()
                && first.chainCount() == second.chainCount()
                && first.templates().equals(second.templates())
                && first.decodeTargetProtectedByChain().equals(second.decodeTargetProtectedByChain())
                && first.resolutions().equals(second.resolutions());
    }
}
