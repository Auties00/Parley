package com.github.auties00.parley.rtp.extension;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzBytes;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.rtp.RtpFormatException;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.List;

/// The fuzz targets of the RTP header extension parsers (`tools/fuzz/README.md`).
class ExtensionFuzzTargets {
    /// The URIs of the extensions whose value Parley parses on its own, as the IANA registry and the WebRTC
    /// documents that define them spell them; the dependency descriptor has a target of its own.
    static final List<URI> URIS = List.of(
            URI.create("urn:ietf:params:rtp-hdrext:sdes:mid"),
            URI.create("urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"),
            URI.create("urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id"),
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time"),
            URI.create("http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"),
            URI.create("urn:ietf:params:rtp-hdrext:ssrc-audio-level"),
            URI.create("urn:ietf:params:rtp-hdrext:csrc-audio-level"),
            URI.create("urn:ietf:params:rtp-hdrext:toffset"),
            URI.create("urn:3gpp:video-orientation"),
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time"),
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/playout-delay"),
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/video-content-type"),
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/video-timing"),
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/color-space"),
            URI.create("http://www.webrtc.org/experiments/rtp-hdrext/video-layers-allocation00"));

    /// The first byte chooses the extension of [#URIS]; the rest is the element value, at most 255 bytes in the
    /// two-byte form of RFC 8285.
    @FuzzTest
    void extension(byte[] data) throws Exception {
        var run = Fuzz.start();
        var input = FuzzBytes.of(data);
        var uri = URIS.get(input.choice(URIS.size()));
        var value = input.rest();
        if (value.length > 255) {
            run.inapplicable("an element value of " + value.length + " bytes, more than RFC 8285 section 4.3 frames");
            return;
        }
        var parsed = run.value("parse " + uri, RtpFormatException.class,
                () -> HeaderExtension.parse(uri, ByteBuffer.wrap(value)).orElse(null));
        run.require(parsed.isPresent() || !run.rejections().isEmpty(), () -> "no value for " + uri
                + ", which Parley parses");
        parsed.ifPresent(extension -> {
            run.output(extension.getClass().getSimpleName());
            extension.toString();
        });
    }

    /// The dependency descriptors of consecutive packets of one stream, separated by the packet marker: each is read
    /// against the latest template structure an earlier one attached, as a receiver reads them.
    @FuzzTest
    void dependencyDescriptor(byte[] data) throws Exception {
        var run = Fuzz.start();
        DependencyDescriptor.TemplateStructure latest = null;
        for (var value : FuzzBytes.split(data)) {
            if (value.length > 255) {
                run.inapplicable("a descriptor of " + value.length + " bytes, more than RFC 8285 section 4.3 frames");
                return;
            }
            var structure = latest;
            var mandatory = run.value("mandatory fields", RtpFormatException.class,
                    () -> DependencyDescriptor.readMandatoryFields(ByteBuffer.wrap(value)));
            var parsed = run.value("parse", RtpFormatException.class, () -> structure == null
                    ? DependencyDescriptor.parse(ByteBuffer.wrap(value))
                    : DependencyDescriptor.parse(ByteBuffer.wrap(value), structure));
            if (parsed.isEmpty()) {
                continue;
            }
            var descriptor = parsed.get();
            run.require(mandatory.isPresent(), () -> "parsed a descriptor whose mandatory fields do not parse");
            run.require(mandatory.get().templateId() == descriptor.templateId()
                            && mandatory.get().frameNumber() == descriptor.frameNumber()
                            && mandatory.get().startOfFrame() == descriptor.startOfFrame()
                            && mandatory.get().endOfFrame() == descriptor.endOfFrame(),
                    () -> "the mandatory fields read alone are not those of the parsed descriptor");
            // the mandatory fields of the AV1 RTP specification, appendix A.8.2: S(1) E(1) template id(6) frame number(16)
            run.require(value.length >= 3, () -> "parsed a descriptor of " + value.length + " bytes");
            run.require(descriptor.startOfFrame() == ((value[0] & 0x80) != 0)
                            && descriptor.endOfFrame() == ((value[0] & 0x40) != 0)
                            && descriptor.templateId() == (value[0] & 0x3F)
                            && descriptor.frameNumber() == ((value[1] & 0xFF) << 8 | value[2] & 0xFF),
                    () -> "mandatory fields that are not those of the first three bytes (AV1 RTP appendix A.8.2)");
            if (descriptor.structure().isPresent()) {
                latest = descriptor.structure().get();
            }
            run.output("DependencyDescriptor");
        }
    }


    /// {@return the seeds: one value of each extension laid out as its document defines it, and the descriptors of
    /// a key frame that attaches its structure and of the delta frame after it, written by Parley}
    static FuzzSeeds seeds() {
        var seeds = new FuzzSeeds()
                .add("extension", "valid-Mid.bin", FuzzSeeds.hex("00 30"))
                .add("extension", "valid-RtpStreamId.bin", FuzzSeeds.hex("01 7230"))
                .add("extension", "valid-RepairedRtpStreamId.bin", FuzzSeeds.hex("02 7231"))
                .add("extension", "valid-AbsSendTime.bin", FuzzSeeds.hex("03 123456"))
                .add("extension", "valid-TransportSequenceNumber.bin", FuzzSeeds.hex("04 0102"))
                .add("extension", "valid-AudioLevel.bin", FuzzSeeds.hex("05 8a"))
                .add("extension", "valid-CsrcAudioLevels.bin", FuzzSeeds.hex("06 0a14"))
                .add("extension", "valid-TransmissionTimeOffset.bin", FuzzSeeds.hex("07 000010"))
                .add("extension", "valid-VideoOrientation.bin", FuzzSeeds.hex("08 01"))
                .add("extension", "valid-AbsCaptureTime.bin", FuzzSeeds.hex("09 0000000100000000"))
                .add("extension", "valid-PlayoutDelay.bin", FuzzSeeds.hex("0a 001010"))
                .add("extension", "valid-VideoContentType.bin", FuzzSeeds.hex("0b 01"))
                .add("extension", "valid-VideoTiming.bin", FuzzSeeds.hex("0c 00 0001 0002 0003 0004 0005 0006"))
                .add("extension", "valid-ColorSpace.bin", FuzzSeeds.hex("0d 01010100"))
                // the one-byte value of the video layers allocation document: every layer inactive
                .add("extension", "valid-VideoLayersAllocation.bin", FuzzSeeds.hex("0e 00"))
                .add("extension", "abs-capture-time-9-bytes.bin", FuzzSeeds.hex("09 000000010000000001"));
        var structure = new DependencyDescriptor.TemplateStructure(0, 1, java.util.List.of(
                new DependencyDescriptor.FrameDependencyTemplate(0, 0,
                        java.util.List.of(DependencyDescriptor.DecodeTargetIndication.SWITCH), java.util.List.of(),
                        java.util.List.of()),
                new DependencyDescriptor.FrameDependencyTemplate(0, 0,
                        java.util.List.of(DependencyDescriptor.DecodeTargetIndication.REQUIRED), java.util.List.of(1),
                        java.util.List.of())),
                0, java.util.List.of(), java.util.List.of());
        var key = DependencyDescriptor.fromTemplate(structure, 0, true, true, 1, true);
        var delta = DependencyDescriptor.fromTemplate(structure, 1, true, true, 2, false);
        var keyValue = java.nio.ByteBuffer.allocate(key.encodedLength(structure));
        key.writeTo(keyValue, structure);
        var deltaValue = java.nio.ByteBuffer.allocate(delta.encodedLength(structure));
        delta.writeTo(deltaValue, structure);
        seeds.add("dependencyDescriptor", "valid-DependencyDescriptor-key-and-delta.bin",
                FuzzSeeds.concat(keyValue.array(), com.github.auties00.parley.fuzz.FuzzBytes.MARKER, deltaValue.array()));
        seeds.add("dependencyDescriptor", "delta-without-structure.bin", deltaValue.array());
        return seeds;
    }
}
