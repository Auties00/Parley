package com.github.auties00.parley.payload;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.util.Objects;
import java.util.Optional;

/// One RTP packet together with what [Depacketizer#parse(RtpPacket)] read from it: whether it starts or ends a frame,
/// whether that frame is a key frame, its layers, its dependency descriptor and its parsed payload header.
///
/// A jitter buffer groups packets into frames with the boundaries and hands the packets of a complete frame to
/// [Depacketizer#assemble(java.util.List)], which reads the media through [#header()] instead of parsing every payload
/// header again; a forwarding unit decides with the key frame flag and the layers which packets to forward.
///
/// Only a depacketizer makes one, from the packet it parsed, so the header always locates the media of this packet's
/// payload. It holds the packet itself, a view that is only as durable as its bytes (see [RtpPacket]): [#copy()]
/// gives one that can be kept after the packet's buffer is reused. Two parsed packets are equal only when they are
/// the same object.
///
/// @implNote This implementation is a class rather than a record so that its constructor is not public: the header
/// holds offsets into the payload it was parsed from, and a constructor open to any packet and any header could not
/// check that they belong together.
/// @spec https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension RTP Payload Format For AV1, Appendix A: Dependency Descriptor RTP Header Extension
public final class ParsedPacket {
    private final RtpPacket packet;
    private final boolean frameStart;
    private final boolean frameEnd;
    private final boolean explicitStart;
    private final boolean keyFrame;
    private final int spatialId;
    private final int temporalId;
    private final Optional<DependencyDescriptor> dependencyDescriptor;
    private final PayloadHeader header;

    /// Creates a parsed packet from a packet and the header parsed from its payload.
    ///
    /// @throws IllegalArgumentException if a layer is negative
    ParsedPacket(RtpPacket packet, boolean frameStart, boolean frameEnd, boolean explicitStart, boolean keyFrame,
                 int spatialId, int temporalId, Optional<DependencyDescriptor> dependencyDescriptor,
                 PayloadHeader header) {
        this.packet = Objects.requireNonNull(packet, "packet cannot be null");
        this.dependencyDescriptor = Objects.requireNonNull(dependencyDescriptor,
                "dependencyDescriptor cannot be null");
        this.header = Objects.requireNonNull(header, "header cannot be null");
        if (spatialId < 0 || temporalId < 0) {
            throw new IllegalArgumentException("negative layer id");
        }
        this.frameStart = frameStart;
        this.frameEnd = frameEnd;
        this.explicitStart = explicitStart;
        this.keyFrame = keyFrame;
        this.spatialId = spatialId;
        this.temporalId = temporalId;
    }

    /// {@return a parsed packet with the boundaries and layers its payload reports, or those of its dependency
    /// descriptor when it carries one}
    static ParsedPacket of(RtpPacket packet, boolean frameStart, boolean frameEnd, boolean explicitStart,
                           boolean keyFrame, int spatialId, int temporalId,
                           Optional<DependencyDescriptor> dependencyDescriptor, PayloadHeader header) {
        if (dependencyDescriptor.isPresent()) {
            var descriptor = dependencyDescriptor.get();
            return new ParsedPacket(packet, descriptor.startOfFrame(), descriptor.endOfFrame(), true, keyFrame,
                    descriptor.spatialId(), descriptor.temporalId(), dependencyDescriptor, header);
        }
        return new ParsedPacket(packet, frameStart, frameEnd, explicitStart, keyFrame, spatialId, temporalId,
                dependencyDescriptor, header);
    }

    /// {@return the packet, a view only as durable as its bytes}
    public RtpPacket packet() {
        return packet;
    }

    /// {@return whether the packet starts a frame: the start bit of the dependency descriptor or of the payload
    /// descriptor, or a guess from the payload (the first slice of an H.264 picture)}
    public boolean frameStart() {
        return frameStart;
    }

    /// {@return whether the packet ends a frame: the end bit of the dependency descriptor or of the payload
    /// descriptor, else the RTP marker bit}
    public boolean frameEnd() {
        return frameEnd;
    }

    /// {@return whether [#frameStart()] comes from a start bit (VP8, VP9, a dependency descriptor, every audio
    /// packet); when `false` it is a guess, and the receiver also needs the end of the previous frame to place the
    /// start}
    public boolean explicitStart() {
        return explicitStart;
    }

    /// {@return whether the packet belongs to a key frame, as far as this one packet tells (always `true` for audio)}
    public boolean keyFrame() {
        return keyFrame;
    }

    /// {@return the spatial layer of the frame: the dependency descriptor's when the packet carries one, else the
    /// payload's, `0` when the format or stream has none}
    public int spatialId() {
        return spatialId;
    }

    /// {@return the temporal layer of the frame: the dependency descriptor's when the packet carries one, else the
    /// payload's, `0` when the format or stream has none}
    public int temporalId() {
        return temporalId;
    }

    /// {@return the dependency descriptor the packet carries, when one is negotiated and parses}
    public Optional<DependencyDescriptor> dependencyDescriptor() {
        return dependencyDescriptor;
    }

    /// {@return the parsed payload header, which only a depacketizer of the same format reads}
    public PayloadHeader header() {
        return header;
    }

    /// {@return this parsed packet over a [copy][RtpPacket#copy()] of the packet, which stays valid after the
    /// packet's buffer is reused; this object itself when the packet already owns its bytes}
    public ParsedPacket copy() {
        var copy = packet.copy();
        return copy == packet ? this : new ParsedPacket(copy, frameStart, frameEnd, explicitStart, keyFrame, spatialId,
                temporalId, dependencyDescriptor, header);
    }

    @Override
    public String toString() {
        return "ParsedPacket[packet=" + packet + ", frameStart=" + frameStart + ", frameEnd=" + frameEnd
                + ", explicitStart=" + explicitStart + ", keyFrame=" + keyFrame + ", spatialId=" + spatialId
                + ", temporalId=" + temporalId + ", dependencyDescriptor=" + dependencyDescriptor + ", header="
                + header + "]";
    }
}
