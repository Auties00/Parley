package com.github.auties00.parley.media;

import java.util.Optional;

/// The metadata of a frame of a payload format the application defines: what its packetizer reads from the frame
/// and its depacketizer writes back, beyond the vocabulary every video frame shares.
///
/// The frame assembler and the statistics read only the shared part: the [frame id][#frameId()] and
/// [dependencies][#dependencies()] (when the depacketizer knows them, the assembler hands the frames out in that
/// order without guessing references), the layers and the picture size.
///
/// {@snippet lang = java :
/// record ResearchFrameMetadata(int temporalId, OptionalLong frameId, List<Long> dependencies, int quantizer)
///         implements CustomFrameMetadata {
///     @Override
///     public MediaKind kind() {
///         return MediaKind.VIDEO;
///     }
///
///     @Override
///     public ResearchFrameMetadata withDependencies(long frameId, List<Long> dependencies) {
///         return new ResearchFrameMetadata(temporalId, OptionalLong.of(frameId), List.copyOf(dependencies),
///                 quantizer);
///     }
/// }
/// }
///
/// @implSpec A custom metadata is immutable. [#withDependencies(long, java.util.List)] returns a copy whose
/// [#frameId()] and [#dependencies()] are the values given, and checks them as the built-in metadata do: every
/// dependency non-negative and below the frame id.
public non-sealed interface CustomFrameMetadata extends FrameMetadata {
    /// {@return the spatial layer of the frame, `0` when the format has none}
    ///
    /// @implSpec The default implementation returns `0`.
    default int spatialId() {
        return 0;
    }

    /// {@return the temporal layer of the frame, `0` when the format has none}
    ///
    /// @implSpec The default implementation returns `0`.
    default int temporalId() {
        return 0;
    }

    /// {@return the picture size of a video frame, when the format tells it}
    ///
    /// @implSpec The default implementation returns an empty optional.
    default Optional<Resolution> resolution() {
        return Optional.empty();
    }
}
