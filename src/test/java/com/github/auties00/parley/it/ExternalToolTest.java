package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The reading of `ffmpeg -decoders`, which the codec interop tests use to tell FFmpeg's default decoder of a codec
/// from a second, independent one, on listings of FFmpeg builds with and without the external AV1 decoders, and the
/// release pin an FFmpeg must match.
@DisplayName("ExternalTool's FFmpeg decoder listing and release pin")
class ExternalToolTest {
    /// The header and part of the table of an FFmpeg build with dav1d and libaom.
    private static final String FULL = """
            Decoders:
             V..... = Video
             A..... = Audio
             S..... = Subtitle
             .F.... = Frame-level multithreading
             ..S... = Slice-level multithreading
             ...X.. = Codec is experimental
             ....B. = Supports draw_horiz_band
             .....D = Supports direct rendering method 1
             ------
             V....D libdav1d             dav1d AV1 decoder by VideoLAN (codec av1)
             V....D libaom-av1           libaom AV1 (codec av1)
             V....D av1                  Alliance for Open Media AV1
             VFS..D vp8                  On2 VP8
             V....D libvpx               libvpx VP8 (codec vp8)
             VFS..D vp9                  Google VP9
             V..... libvpx-vp9           libvpx VP9 (codec vp9)
            """;

    /// An FFmpeg build with libaom alone, and an experimental decoder listed first for its codec.
    private static final String AOM_ONLY = """
             ------
             V....D libaom-av1           libaom AV1 (codec av1)
             V....D av1                  Alliance for Open Media AV1
             V..X.D vvc_x                Experimental VVC (codec vvc)
             V....D vvc                  VVC (Versatile Video Coding)
            """;

    @Test
    @DisplayName("takes the first decoder listed for a codec, skipping an experimental one, as FFmpeg does")
    void defaultDecoder() {
        assertEquals(Optional.of("libdav1d"), ExternalTool.defaultDecoder(FULL, "av1"));
        assertEquals(Optional.of("vp8"), ExternalTool.defaultDecoder(FULL, "vp8"));
        assertEquals(Optional.of("vp9"), ExternalTool.defaultDecoder(FULL, "vp9"));
        assertEquals(Optional.of("libaom-av1"), ExternalTool.defaultDecoder(AOM_ONLY, "av1"));
        assertEquals(Optional.of("vvc"), ExternalTool.defaultDecoder(AOM_ONLY, "vvc"));
        assertEquals(Optional.empty(), ExternalTool.defaultDecoder(FULL, "h264"));
    }

    @Test
    @DisplayName("reads each decoder's codec and leaves the legend out")
    void decoders() {
        var decoders = ExternalTool.decoders(FULL);
        assertEquals(7, decoders.size());
        assertEquals("av1", decoders.get("libaom-av1").codec());
        assertEquals("vp9", decoders.get("vp9").codec());
        assertFalse(decoders.containsKey("V....."));
        assertTrue(ExternalTool.decoders(AOM_ONLY).get("vvc_x").experimental());
        assertFalse(ExternalTool.decoders(AOM_ONLY).containsKey("libdav1d"),
                "a build without dav1d lists no dav1d decoder for the cross-check to pick");
    }

    @Test
    @DisplayName("accepts only the pinned release in the first line of ffmpeg -version")
    void release() {
        assertTrue(ExternalTool.isRelease("ffmpeg version 8.0.1 Copyright (c) 2000-2025 the FFmpeg developers",
                "8.0.1"));
        assertTrue(ExternalTool.isRelease("ffmpeg version 8.0.1", "8.0.1"));
        assertFalse(ExternalTool.isRelease("ffmpeg version 8.0.10 Copyright (c) 2000-2026 the FFmpeg developers",
                "8.0.1"), "a later release sharing the prefix");
        assertFalse(ExternalTool.isRelease("ffmpeg version N-121951-g4d5e3f1a2b-20251201 Copyright (c) 2000-2025",
                "8.0.1"), "a development snapshot");
        assertFalse(ExternalTool.isRelease("ffmpeg version 8.0 Copyright (c) 2000-2025 the FFmpeg developers",
                "8.0.1"), "an earlier release");
        assertFalse(ExternalTool.isRelease("", "8.0.1"), "a program that printed nothing");
    }

    @Test
    @DisplayName("reads a release for FFmpeg and for OpenH264 from the pin file")
    void pins() {
        assertTrue(ExternalTool.pinnedVersion("ffmpeg").matches("\\d+\\.\\d+(\\.\\d+)?"));
        assertTrue(ExternalTool.pinnedVersion("openh264").matches("\\d+\\.\\d+\\.\\d+"));
    }
}
