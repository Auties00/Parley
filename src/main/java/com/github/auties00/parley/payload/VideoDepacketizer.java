package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/// The depacketizer of the formats whose frames span packets: the [FrameDepacketizer] of the payload format underneath
/// parses each payload and assembles the frames, and this depacketizer adds what the header extensions carry.
///
/// Every built-in video format makes one, and so does a [CustomPayloadFormat] whose frames span packets, through
/// [#of(FrameDepacketizer, DepacketizerConfig)].
///
/// When the AV1 dependency descriptor is negotiated, a packet's descriptor gives its frame boundaries, and the first
/// packet's descriptor the frame's id (its unwrapped 16-bit frame number) and dependencies (the ids its frame
/// differences name). A packet without the extension, or with one shorter than its mandatory fields, keeps the
/// payload's own boundaries. A descriptor is read against the template structure of its frame: the latest one, or the
/// one before it for a frame older than the latest structure's key frame. A packet whose descriptor cannot be read (its
/// structure has not arrived yet, or is older than the two kept) is rejected, so a receiver counts it as not received
/// and asks for it again once it holds the structure, as libwebrtc does. When the orientation, color space or content
/// type extension is negotiated, each frame gets the presentation the sender signals in its last packet, where 3GPP TS
/// 26.114 and libwebrtc write them.
///
/// @spec https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension RTP Payload Format For AV1, Appendix A: Dependency Descriptor RTP Header Extension
/// @spec https://www.3gpp.org/ftp/Specs/archive/26_series/26.114/ 3GPP TS 26.114: IP Multimedia Subsystem (IMS); Multimedia telephony; Media handling and interaction
public final class VideoDepacketizer implements Depacketizer {
    /// Reads a dependency descriptor, the seam tests replace.
    @FunctionalInterface
    interface DescriptorReader {
        /// {@return the descriptor of an extension value}
        ///
        /// @throws RtpFormatException if it does not parse
        DependencyDescriptor read(ByteBuffer value, Optional<TemplateStructure> latest) throws RtpFormatException;
    }

    /// The length of a descriptor's mandatory fields: the frame boundaries, the template id and the 16-bit frame
    /// number that follows them.
    private static final int MANDATORY_LENGTH = 3;

    /// The most frames a key frame that attaches a structure may fall behind the latest structure's frame and still be
    /// a late packet of the same numbering; farther behind, the sender restarted its frame numbers.
    private static final int MAX_REORDERED_FRAMES = 128;

    /// The reader of the library's own parser.
    private static final DescriptorReader PARSER = (value, latest) -> latest.isPresent()
            ? DependencyDescriptor.parse(value, latest.get()) : DependencyDescriptor.parse(value);

    /// The depacketizer of the payload format.
    private final FrameDepacketizer inner;

    /// The negotiated id of the dependency descriptor extension, empty when it is not read.
    private final OptionalInt extensionId;

    /// The descriptor parser.
    private final DescriptorReader reader;

    /// The reader of the stream's presentation, empty when no presentation extension is negotiated.
    private final Optional<PresentationReader> presentation;

    /// The unwrapper of frame numbers.
    private final Unwrapper frameNumbers = new Unwrapper(16);

    /// The unwrapper of the frame numbers of the packets parsed, which places each packet's frame against the frames
    /// that attached the structures; replaced when the sender restarts its frame numbers.
    private Unwrapper parsedFrameNumbers = new Unwrapper(16);

    /// The latest template structure seen.
    private Optional<TemplateStructure> structure = Optional.empty();

    /// The unwrapped frame number of the frame that attached [#structure], or `-1` before the first.
    private long structureFrame = -1;

    /// The template structure before [#structure], which the frames older than [#structureFrame] use.
    private Optional<TemplateStructure> previousStructure = Optional.empty();

    /// The unwrapped frame number of the frame that attached [#previousStructure], or `-1` when there is none.
    private long previousStructureFrame = -1;

    /// Creates a depacketizer.
    VideoDepacketizer(FrameDepacketizer inner, OptionalInt extensionId, DescriptorReader reader,
                      Optional<PresentationReader> presentation) {
        this.inner = inner;
        this.extensionId = extensionId;
        this.reader = reader;
        this.presentation = presentation;
    }

    /// {@return the depacketizer of a payload format, reading the dependency descriptor and the frames'
    /// presentation from the header extensions `config` names}
    ///
    /// @param inner  the format's own depacketizer, which the returned one owns from now on
    /// @param config the header extensions to read
    public static VideoDepacketizer of(FrameDepacketizer inner, DepacketizerConfig config) {
        Objects.requireNonNull(inner, "inner cannot be null");
        Objects.requireNonNull(config, "config cannot be null");
        return new VideoDepacketizer(inner, config.dependencyDescriptorExtensionId(), PARSER,
                PresentationReader.of(config));
    }

    @Override
    public ParsedPacket parse(RtpPacket packet) throws PayloadFormatException {
        return inner.parse(packet, descriptor(packet));
    }

    @Override
    public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
        var frame = inner.assemble(packetsOfOneFrame);
        var descriptor = packetsOfOneFrame.getFirst().dependencyDescriptor();
        if (descriptor.isPresent()) {
            var id = frameNumbers.unwrap(descriptor.get().frameNumber());
            var dependencies = new ArrayList<Long>();
            for (var difference : descriptor.get().frameDependencies()) {
                if (difference > 0 && id - difference >= 0) {
                    dependencies.add(id - difference);
                }
            }
            frame = frame.withMetadata(frame.metadata().withDependencies(id, frame.keyFrame() ? List.of()
                    : dependencies));
        }
        if (presentation.isPresent()) {
            var shown = presentation.get().observe(packetsOfOneFrame.getLast().packet());
            frame = presentation.get().apply(frame, shown);
        }
        return frame;
    }

    /// {@return the descriptor of a packet, remembering the structure it carries; `null` when the extension is not
    /// negotiated or absent, or is shorter than its mandatory fields and does not parse}
    ///
    /// @throws PayloadFormatException if the descriptor does not parse against the structure of its frame, or no
    ///                                structure known applies to its frame
    private DependencyDescriptor descriptor(RtpPacket packet) throws PayloadFormatException {
        if (extensionId.isEmpty()) {
            return null;
        }
        var value = packet.extension(extensionId.getAsInt());
        if (value.isEmpty()) {
            return null;
        }
        var bytes = value.get();
        if (bytes.remaining() < MANDATORY_LENGTH) {
            try {
                var descriptor = reader.read(bytes, structure);
                if (descriptor.structure().isPresent()) {
                    structure = descriptor.structure();
                }
                return descriptor;
            } catch (RtpFormatException exception) {
                return null;
            }
        }
        var number = Payloads.u16(bytes, bytes.position() + 1);
        var frame = parsedFrameNumbers.unwrap(number);
        var applying = structure;
        if (structureFrame >= 0 && frame < structureFrame) {
            applying = previousStructureFrame >= 0 && frame >= previousStructureFrame ? previousStructure
                    : Optional.empty();
        }
        DependencyDescriptor descriptor;
        try {
            descriptor = reader.read(bytes, applying);
        } catch (RtpFormatException exception) {
            throw new PayloadFormatException("the dependency descriptor does not parse against the structure of "
                    + "its frame", exception);
        }
        if (descriptor.structure().isPresent()) {
            if (structureFrame >= 0 && frame < structureFrame - MAX_REORDERED_FRAMES) {
                // A key frame this far behind is a sender that restarted its frame numbers, not a late packet
                parsedFrameNumbers = new Unwrapper(16);
                frame = parsedFrameNumbers.unwrap(number);
                previousStructure = Optional.empty();
                previousStructureFrame = -1;
                structure = descriptor.structure();
                structureFrame = frame;
            } else if (frame > structureFrame) {
                previousStructure = structure;
                previousStructureFrame = structureFrame;
                structure = descriptor.structure();
                structureFrame = frame;
            } else if (frame == structureFrame) {
                structure = descriptor.structure();
            } else if (frame == previousStructureFrame) {
                previousStructure = descriptor.structure();
            }
        }
        return descriptor;
    }
}
