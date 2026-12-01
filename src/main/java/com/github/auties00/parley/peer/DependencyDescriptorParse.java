package com.github.auties00.parley.peer;

import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;

import java.nio.ByteBuffer;

/// The dependency descriptor of one forwarded packet, parsed once for every subscriber it is forwarded to.
///
/// A descriptor is read against the template structure a subscriber's [DependencyDescriptorRewriter] knows for the
/// source, so the parse is kept with the structure it was read against, compared by identity: the rewriters that
/// read a structure-carrying packet through the same parse keep the very structure it parsed, so they find the
/// parse of every later packet of the source here; a rewriter that knows another structure, or none, parses again
/// and the result replaces the kept one. One instance travels with one [FrameSink.Forwarded] and is used by the
/// thread that forwards it to every sender in turn; it is not thread-safe.
///
/// @spec https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension RTP Payload Format For AV1, Appendix A: Dependency Descriptor RTP Header Extension
final class DependencyDescriptorParse {
    /// Whether a parse was kept.
    private boolean parsed;
    /// The structure the kept parse was read against, or `null` for one read without.
    private TemplateStructure structure;
    /// The kept descriptor, or `null` when the kept parse failed.
    private DependencyDescriptor descriptor;
    /// The failure of the kept parse, or `null` when it succeeded.
    private RtpFormatException failure;

    /// {@return the descriptor `value` holds, read against `known`, or without a structure when `known` is `null`}
    ///
    /// @param value the descriptor as the source wrote it, between position and limit; not modified
    /// @throws RtpFormatException if the descriptor does not parse against `known`
    DependencyDescriptor parse(ByteBuffer value, TemplateStructure known) throws RtpFormatException {
        if (!parsed || structure != known) {
            parsed = true;
            structure = known;
            try {
                descriptor = known == null ? DependencyDescriptor.parse(value) : DependencyDescriptor.parse(value, known);
                failure = null;
            } catch (RtpFormatException exception) {
                descriptor = null;
                failure = exception;
            }
        }
        if (failure != null) {
            throw failure;
        }
        return descriptor;
    }
}
