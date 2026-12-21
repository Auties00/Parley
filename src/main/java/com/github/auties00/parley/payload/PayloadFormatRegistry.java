package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/// An immutable table of the payload formats an application adds to, or puts in place of, the built-in ones, by
/// media type.
///
/// [PayloadFormat#of(Codec, PayloadFormatRegistry)] makes a codec's format with the registry's factory for the
/// codec's media type, compared ignoring case, and falls back to [PayloadFormat#of(Codec)] for any other codec. A
/// registry is consulted when a stream is set up, once per codec, never per packet: a stream holds the format it
/// resolved.
///
/// A factory may stand in for a built-in format, such as `audio/opus` on a [non-standard RTP clock][OpusRtpProfile]
/// for a peer that runs one, or a [CustomPayloadFormat] for a codec Parley has no format for.
///
/// {@snippet lang = java :
/// var registry = PayloadFormatRegistry.builder()
///         .register("audio/opus", codec -> OpusFormat.of(codec, OpusRtpProfile.of(codec.clockRate(),
///                 codec.channelCount())))
///         .register("video/x-research", codec -> researchFormat(codec))      // the application's own format
///         .build();
/// }
///
/// # Threading
///
/// A registry is immutable and safe to share. Its factories are called on the thread that resolves a format, and
/// must be safe to call from several threads at once. Two registries are equal when they hold equal factories under
/// the same media types.
public final class PayloadFormatRegistry {
    /// The registry without formats of its own.
    private static final PayloadFormatRegistry EMPTY = new PayloadFormatRegistry(Map.of());

    /// The factories by lowercase media type.
    private final Map<String, Function<? super Codec, ? extends PayloadFormat>> factories;

    /// Creates a registry over a table the caller no longer changes.
    private PayloadFormatRegistry(Map<String, Function<? super Codec, ? extends PayloadFormat>> factories) {
        this.factories = factories;
    }

    /// {@return the registry without formats of its own, with which [PayloadFormat#of(Codec,
    /// PayloadFormatRegistry)] makes the formats [PayloadFormat#of(Codec)] makes}
    public static PayloadFormatRegistry empty() {
        return EMPTY;
    }

    /// {@return a builder of a registry}
    public static Builder builder() {
        return new Builder();
    }

    /// {@return the media types the registry has a format for, lowercase, unmodifiable}
    public Set<String> mediaTypes() {
        return factories.keySet();
    }

    /// {@return the format the registry makes for a codec, or an empty optional when it has none for its media type}
    ///
    /// @param codec the codec
    /// @throws IllegalArgumentException if the factory rejects the codec
    /// @throws IllegalStateException    if the factory returns `null` or a format of a codec that does not
    ///                                  [match][Codec#matches(Codec)] `codec`
    public Optional<PayloadFormat> formatOf(Codec codec) {
        return Optional.ofNullable(resolve(Objects.requireNonNull(codec, "codec cannot be null")));
    }

    /// {@return the format the registry makes for a codec, or `null` when it has none for its media type}
    ///
    /// @throws IllegalStateException if the factory returns `null` or a format of another codec
    PayloadFormat resolve(Codec codec) {
        if (factories.isEmpty()) {
            return null;
        }
        var factory = factories.get(codec.mimeType().toLowerCase(Locale.ROOT));
        if (factory == null) {
            return null;
        }
        var format = factory.apply(codec);
        if (format == null) {
            throw new IllegalStateException("the payload format factory of " + codec.mimeType() + " returned null");
        }
        if (!format.codec().matches(codec)) {
            throw new IllegalStateException("the payload format factory of " + codec.mimeType()
                    + " returned a format of another codec: " + format.codec());
        }
        return format;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof PayloadFormatRegistry that && factories.equals(that.factories);
    }

    @Override
    public int hashCode() {
        return factories.hashCode();
    }

    @Override
    public String toString() {
        return "PayloadFormatRegistry" + factories.keySet();
    }

    /// A builder of a [PayloadFormatRegistry]; not safe for concurrent use.
    public static final class Builder {
        /// The factories registered so far, by lowercase media type.
        private final Map<String, Function<? super Codec, ? extends PayloadFormat>> factories = new HashMap<>();

        /// Creates an empty builder.
        private Builder() {
        }

        /// Makes the registry make the format of every codec of a media type with `factory`, replacing an earlier
        /// factory of the same type and any built-in format.
        ///
        /// @param mimeType the media type, `audio/<name>` or `video/<name>`, compared ignoring case
        /// @param factory  the factory, which may throw [IllegalArgumentException] for a codec it rejects (a clock
        ///                 rate the format does not allow) and must return a format of the codec it is given
        /// @return this builder
        /// @throws IllegalArgumentException if `mimeType` is not of the form `audio/<name>` or `video/<name>`
        public Builder register(String mimeType, Function<? super Codec, ? extends PayloadFormat> factory) {
            Objects.requireNonNull(mimeType, "mimeType cannot be null");
            Objects.requireNonNull(factory, "factory cannot be null");
            var lower = mimeType.toLowerCase(Locale.ROOT);
            if (lower.length() <= "audio/".length()
                    || !(lower.startsWith("audio/") || lower.startsWith("video/"))) {
                throw new IllegalArgumentException("not an audio or video media type: " + mimeType);
            }
            factories.put(lower, factory);
            return this;
        }

        /// {@return the registry of the formats registered so far; later registrations do not change it}
        public PayloadFormatRegistry build() {
            return factories.isEmpty() ? EMPTY : new PayloadFormatRegistry(Map.copyOf(factories));
        }
    }
}
