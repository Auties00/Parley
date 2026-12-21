package com.github.auties00.parley.rtp.extension;

import java.net.URI;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/// An immutable set of [HeaderExtensionCodec]s keyed by the URI of the extension each parses, the vocabulary a
/// [HeaderExtensionMap] adds to the extensions Parley defines.
///
/// A registry is consulted when a map is built ([HeaderExtensionMap#withRegistry(HeaderExtensionRegistry)]), which
/// resolves it into an array indexed by element id; nothing looks a URI up in it while packets flow. Two registries
/// are equal when they hold equal codecs under the same URIs, so a map rebuilt with an equal registry is equal too.
///
/// {@snippet lang = java :
/// // frameCounterCodec parses the values of the extension frameCounterUri names
/// var registry = HeaderExtensionRegistry.of(frameCounterCodec);
/// var extensions = HeaderExtensionMap.of(Map.of(7, frameCounterUri)).withRegistry(registry);
/// }
///
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
public final class HeaderExtensionRegistry {
    private static final HeaderExtensionRegistry EMPTY = new HeaderExtensionRegistry(Map.of());

    /// The URIs Parley parses into its own records, which no codec may take over.
    private static final Set<URI> BUILT_IN = Set.of(HeaderExtensionUris.MID, HeaderExtensionUris.RTP_STREAM_ID,
            HeaderExtensionUris.REPAIRED_RTP_STREAM_ID, HeaderExtensionUris.ABS_SEND_TIME,
            HeaderExtensionUris.TRANSPORT_WIDE_CC, HeaderExtensionUris.AUDIO_LEVEL,
            HeaderExtensionUris.CSRC_AUDIO_LEVEL, HeaderExtensionUris.TOFFSET, HeaderExtensionUris.VIDEO_ORIENTATION,
            HeaderExtensionUris.ABS_CAPTURE_TIME, HeaderExtensionUris.PLAYOUT_DELAY,
            HeaderExtensionUris.VIDEO_CONTENT_TYPE, HeaderExtensionUris.VIDEO_TIMING, HeaderExtensionUris.COLOR_SPACE,
            HeaderExtensionUris.VIDEO_LAYERS_ALLOCATION, HeaderExtensionUris.DEPENDENCY_DESCRIPTOR);

    private final Map<URI, HeaderExtensionCodec<?>> codecs;

    private HeaderExtensionRegistry(Map<URI, HeaderExtensionCodec<?>> codecs) {
        this.codecs = codecs;
    }

    /// {@return a registry without codecs, which adds nothing to the built-in extensions}
    public static HeaderExtensionRegistry empty() {
        return EMPTY;
    }

    /// Creates a registry of codecs.
    ///
    /// @param codecs the codecs, at most one per URI
    /// @return the registry
    /// @throws IllegalArgumentException if two codecs parse the same URI, or one parses an extension Parley defines
    public static HeaderExtensionRegistry of(HeaderExtensionCodec<?>... codecs) {
        Objects.requireNonNull(codecs, "codecs cannot be null");
        return of(java.util.Arrays.asList(codecs));
    }

    /// Creates a registry of codecs.
    ///
    /// @param codecs the codecs, at most one per URI
    /// @return the registry
    /// @throws IllegalArgumentException if two codecs parse the same URI, or one parses an extension Parley defines
    public static HeaderExtensionRegistry of(Collection<? extends HeaderExtensionCodec<?>> codecs) {
        Objects.requireNonNull(codecs, "codecs cannot be null");
        var byUri = new LinkedHashMap<URI, HeaderExtensionCodec<?>>();
        for (var codec : codecs) {
            Objects.requireNonNull(codec, "codec cannot be null");
            var uri = Objects.requireNonNull(codec.uri(), "the codec's uri cannot be null");
            if (BUILT_IN.contains(uri)) {
                throw new IllegalArgumentException("Parley parses " + uri + " itself");
            }
            if (byUri.putIfAbsent(uri, codec) != null) {
                throw new IllegalArgumentException("two codecs parse " + uri);
            }
        }
        return byUri.isEmpty() ? EMPTY : new HeaderExtensionRegistry(java.util.Collections.unmodifiableMap(byUri));
    }

    /// {@return a registry with the codecs of this one and `codec`}
    ///
    /// @param codec the codec to add
    /// @throws IllegalArgumentException if a codec of this registry parses its URI already, or it parses an extension
    ///                                  Parley defines
    public HeaderExtensionRegistry with(HeaderExtensionCodec<?> codec) {
        Objects.requireNonNull(codec, "codec cannot be null");
        var all = new java.util.ArrayList<HeaderExtensionCodec<?>>(codecs.values());
        all.add(codec);
        return of(all);
    }

    /// {@return the codec registered for `uri`}
    ///
    /// @param uri the extension URI
    public Optional<HeaderExtensionCodec<?>> codecOf(URI uri) {
        return Optional.ofNullable(codecs.get(Objects.requireNonNull(uri, "uri cannot be null")));
    }

    /// {@return the URIs the registry has codecs for, in registration order}
    public Set<URI> uris() {
        return codecs.keySet();
    }

    /// {@return the codec of `uri`, or `null`}
    HeaderExtensionCodec<?> lookup(URI uri) {
        return codecs.get(uri);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof HeaderExtensionRegistry that && codecs.equals(that.codecs);
    }

    @Override
    public int hashCode() {
        return codecs.hashCode();
    }

    @Override
    public String toString() {
        return "HeaderExtensionRegistry" + codecs.keySet();
    }
}
