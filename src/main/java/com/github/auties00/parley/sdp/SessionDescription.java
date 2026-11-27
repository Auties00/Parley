package com.github.auties00.parley.sdp;

import java.util.AbstractList;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.RandomAccess;
import java.util.concurrent.ConcurrentHashMap;

/// A parsed session description: its session-level lines and its media sections.
///
/// [#parse(String)] accepts `CRLF` and bare `LF` line endings, skips blank lines, ignores white space before a
/// line's type and keeps every value other than an `m=` value verbatim, trailing white space included, so
/// [#encode()] reproduces those lines with `CRLF` endings. An `m=` line is split into the components of its
/// [MediaDescription] and encoded back from them by [MediaDescription#mediaLineValue()]: single spaces between the
/// tokens, no trailing white space and no port count (`49170/2` encodes as `49170`). The parser is lenient about line
/// order and unknown line types, as the offer/answer model asks of a receiver; it rejects only a line that does not
/// start with a lowercase letter and `=`, and a malformed `m=` line. A description is built by hand from [SdpLine]s and [MediaDescription]s:
///
/// {@snippet lang = java :
/// var audio = new MediaDescription("audio", 4000, "RTP/AVP", List.of("0"), List.of(
///         new SdpLine('c', "IN IP4 192.0.2.10"),
///         SdpLine.attribute("rtpmap", "0 PCMU/8000"),
///         SdpLine.flag("sendrecv")));
/// var offer = new SessionDescription(List.of(
///         new SdpLine('v', "0"),
///         new SdpLine('o', "- 1 1 IN IP4 192.0.2.10"),
///         new SdpLine('s', "-"),
///         new SdpLine('t', "0 0")), List.of(audio));
/// String text = offer.encode();
/// }
///
/// @param lines the session-level lines, from `v=` up to the first `m=` line
/// @param media the media sections, in order
/// @spec https://www.rfc-editor.org/rfc/rfc8866.html RFC 8866: SDP: Session Description Protocol
public record SessionDescription(List<SdpLine> lines, List<MediaDescription> media) {
    /// Creates a description, copying its lists.
    ///
    /// @param lines the session-level lines
    /// @param media the media sections
    /// @throws NullPointerException     if either list or one of its elements is `null`
    /// @throws IllegalArgumentException if one of `lines` is an `m=` line, which would start a media section
    public SessionDescription {
        lines = lines instanceof SessionLines indexed ? indexed : new SessionLines(List.copyOf(lines));
        media = List.copyOf(media);
        for (var line : lines) {
            if (line.type() == 'm') {
                throw new IllegalArgumentException("an m= line cannot be a session-level line: " + line);
            }
        }
    }

    /// Parses a session description.
    ///
    /// @param text the description, with `CRLF` or `LF` line endings
    /// @return the parsed description
    /// @throws SdpFormatException if a line is not of the form `<type>=<value>` with a lowercase letter as its type,
    ///                            or an `m=` line is malformed
    public static SessionDescription parse(String text) throws SdpFormatException {
        Objects.requireNonNull(text, "text cannot be null");
        try {
            return parseLines(text);
        } catch (IllegalArgumentException exception) {
            throw new SdpFormatException(String.valueOf(exception.getMessage()), exception);
        }
    }

    /// Parses the lines of a description, throwing [IllegalArgumentException] for a malformed one.
    private static SessionDescription parseLines(String text) {
        var sessionLines = new ArrayList<SdpLine>();
        var sections = new ArrayList<MediaDescription>();
        String mediaValue = null;
        var mediaLines = new ArrayList<SdpLine>();
        for (var raw : SdpPatterns.LINE_BREAK.split(text)) {
            var end = raw.length();
            while (end > 0 && raw.charAt(end - 1) == '\r') {
                end--;
            }
            var line = raw.substring(0, end).stripLeading();
            if (line.isBlank()) {
                continue;
            }
            if (line.length() < 2 || line.charAt(1) != '=') {
                throw new IllegalArgumentException("malformed SDP line: " + line);
            }
            var parsed = new SdpLine(line.charAt(0), line.substring(2));
            if (parsed.type() == 'm') {
                if (mediaValue != null) {
                    sections.add(MediaDescription.parse(mediaValue, mediaLines));
                    mediaLines = new ArrayList<>();
                }
                mediaValue = parsed.value();
            } else if (mediaValue == null) {
                sessionLines.add(parsed);
            } else {
                mediaLines.add(parsed);
            }
        }
        if (mediaValue != null) {
            sections.add(MediaDescription.parse(mediaValue, mediaLines));
        }
        return new SessionDescription(sessionLines, sections);
    }

    /// {@return the value of the first session-level attribute named `name`: an empty string for a property
    /// attribute, or an empty optional when the session level has no such attribute}
    ///
    /// @param name the attribute name, compared case-sensitively
    public Optional<String> attribute(String name) {
        Objects.requireNonNull(name, "name cannot be null");
        if (name.indexOf(':') < 0) {
            return Optional.ofNullable(((SessionLines) lines).index().attributeValues.get(name));
        }
        for (var line : lines) {
            if (line.isAttribute(name)) {
                return Optional.of(line.attributeValue().orElse(""));
            }
        }
        return Optional.empty();
    }

    /// {@return the value of an attribute of a media section, falling back to the session level, or an empty
    /// optional when neither level carries it}
    ///
    /// Attributes such as `ice-ufrag`, `fingerprint` and `setup` may appear at either level, the media level taking
    /// precedence.
    ///
    /// @param section the media section, normally one of [#media()]
    /// @param name    the attribute name, compared case-sensitively
    public Optional<String> attribute(MediaDescription section, String name) {
        return section.attribute(name).or(() -> attribute(name));
    }

    /// {@return the first media section of a media type, or an empty optional when there is none}
    ///
    /// @param mediaType the media type, such as `audio`, compared case-sensitively
    public Optional<MediaDescription> firstMedia(String mediaType) {
        Objects.requireNonNull(mediaType, "mediaType cannot be null");
        return media.stream()
                .filter(section -> section.media().equals(mediaType))
                .findFirst();
    }

    /// {@return the connection address of a media section, falling back to the session-level `c=` line, or an empty
    /// optional when neither level has one}
    ///
    /// @param section the media section, normally one of [#media()]
    /// @see MediaDescription#connectionAddress()
    public Optional<String> connectionAddress(MediaDescription section) {
        return section.connectionAddress().or(() -> ((SessionLines) lines).index().connectionAddress);
    }

    /// {@return the unmodifiable session-level bandwidths of the well-formed `b=` lines, in order}
    ///
    /// @see MediaDescription#bandwidths()
    public List<Bandwidth> bandwidths() {
        return ((SessionLines) lines).index().bandwidths;
    }

    /// {@return the unmodifiable typed attributes of the session-level `a=` lines, in order}
    ///
    /// @see SdpAttribute#parse(SdpLine)
    public List<SdpAttribute> typedAttributes() {
        var result = new ArrayList<SdpAttribute>();
        for (var line : lines) {
            if (line.type() == 'a') {
                result.add(SdpAttribute.parse(line));
            }
        }
        return List.copyOf(result);
    }

    /// {@return the unmodifiable session-level typed attributes that are instances of `type`, in order}
    ///
    /// @param type the attribute record class, such as `SdpAttribute.Group.class`
    /// @param <T>  the attribute record type
    @SuppressWarnings("unchecked")
    public <T extends SdpAttribute> List<T> attributes(Class<T> type) {
        Objects.requireNonNull(type, "type cannot be null");
        var typed = ((SessionLines) lines).index().typed;
        var cached = typed.get(type);
        return (List<T>) (cached != null ? cached : typed.computeIfAbsent(type, this::parseAttributes));
    }

    /// {@return the unmodifiable session-level typed attributes that are instances of `type`, parsed from the lines}
    private List<? extends SdpAttribute> parseAttributes(Class<?> type) {
        var result = new ArrayList<SdpAttribute>();
        for (var line : lines) {
            if (line.type() == 'a' && SdpAttributeNames.mayParseAs(line, type)) {
                var attribute = SdpAttribute.parse(line);
                if (type.isInstance(attribute)) {
                    result.add(attribute);
                }
            }
        }
        return List.copyOf(result);
    }

    /// {@return the first session-level typed attribute that is an instance of `type`, or an empty optional when
    /// there is none}
    ///
    /// @param type the attribute record class
    /// @param <T>  the attribute record type
    public <T extends SdpAttribute> Optional<T> attribute(Class<T> type) {
        var attributes = attributes(type);
        return attributes.isEmpty() ? Optional.empty() : Optional.of(attributes.getFirst());
    }

    /// {@return the first typed attribute of `type` in a media section, falling back to the session level, or an
    /// empty optional when neither level carries one}
    ///
    /// @param section the media section, normally one of [#media()]
    /// @param type    the attribute record class
    /// @param <T>     the attribute record type
    public <T extends SdpAttribute> Optional<T> attribute(MediaDescription section, Class<T> type) {
        return section.attribute(type).or(() -> attribute(type));
    }

    /// {@return the origin of the `o=` line, or an empty optional when there is none or it is malformed}
    public Optional<Origin> origin() {
        for (var line : lines) {
            if (line.type() == 'o') {
                return Origin.tryParse(line.value());
            }
        }
        return Optional.empty();
    }

    /// {@return the unmodifiable session-level `a=group:BUNDLE` groups, in order}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8843.html RFC 8843: Negotiating Media Multiplexing Using the Session Description Protocol (SDP)
    public List<SdpAttribute.Group> bundleGroups() {
        return attributes(SdpAttribute.Group.class).stream().filter(SdpAttribute.Group::isBundle).toList();
    }

    /// {@return the media section whose `a=mid` is `mid`, or an empty optional when there is none}
    ///
    /// @param mid the identification tag
    public Optional<MediaDescription> mediaByMid(String mid) {
        Objects.requireNonNull(mid, "mid cannot be null");
        for (var section : media) {
            if (section.mid().filter(mid::equals).isPresent()) {
                return Optional.of(section);
            }
        }
        return Optional.empty();
    }

    /// {@return the direction of a media section: its own direction attribute, else the session-level one, else
    /// `SENDRECV`}
    ///
    /// @param section the media section, normally one of [#media()]
    public MediaDirection direction(MediaDescription section) {
        return section.direction()
                .or(() -> attribute(SdpAttribute.Direction.class).map(SdpAttribute.Direction::direction))
                .orElse(MediaDirection.SENDRECV);
    }

    /// {@return a copy of this description with other media sections}
    ///
    /// @param newMedia the media sections
    public SessionDescription withMedia(List<MediaDescription> newMedia) {
        return new SessionDescription(lines, newMedia);
    }

    /// {@return a copy of this description with other session-level lines}
    ///
    /// @param newLines the session-level lines
    public SessionDescription withLines(List<SdpLine> newLines) {
        return new SessionDescription(newLines, media);
    }

    /// {@return the description text with `CRLF` line endings, a terminator after the last line included}
    public String encode() {
        var builder = new StringBuilder();
        for (var line : lines) {
            builder.append(line).append("\r\n");
        }
        for (var section : media) {
            builder.append("m=").append(section.mediaLineValue()).append("\r\n");
            for (var line : section.lines()) {
                builder.append(line).append("\r\n");
            }
        }
        return builder.toString();
    }

    /// {@return the same text as [#encode()]}
    @Override
    public String toString() {
        return encode();
    }

    /// {@return the address token of a `c=` value such as `IN IP4 203.0.113.7`: its third token without a multicast
    /// `/ttl` suffix, or an empty optional when the value has fewer than three tokens}
    static Optional<String> connectionAddressOf(String value) {
        var tokens = SdpPatterns.SPACES.split(value.trim());
        if (tokens.length < 3) {
            return Optional.empty();
        }
        var address = tokens[2];
        var slash = address.indexOf('/');
        return Optional.of(slash < 0 ? address : address.substring(0, slash));
    }

    /// The unmodifiable session-level lines of a description, with an index of them built on first use.
    ///
    /// A description is searched at the session level once for each media section that lacks an attribute, so
    /// scanning the lines on every search made applying and answering a description cost its sections times its
    /// session-level lines. The index is derived from the lines alone, so a copy of the description that keeps them
    /// shares it.
    private static final class SessionLines extends AbstractList<SdpLine> implements RandomAccess {
        /// The lines, unmodifiable.
        private final List<SdpLine> lines;

        /// The index, or `null` until the first search; racing threads may each build one, all equal.
        private volatile Index index;

        /// Wraps unmodifiable lines.
        private SessionLines(List<SdpLine> lines) {
            this.lines = lines;
        }

        @Override
        public SdpLine get(int index) {
            return lines.get(index);
        }

        @Override
        public int size() {
            return lines.size();
        }

        /// {@return the index of the lines, building it on the first call}
        private Index index() {
            var result = index;
            if (result == null) {
                result = new Index(lines);
                index = result;
            }
            return result;
        }
    }

    /// The session-level values a description looks up for each of its media sections.
    private static final class Index {
        /// The value of the first `a=` line of each attribute name: an empty string for a property attribute.
        private final Map<String, String> attributeValues;

        /// The bandwidths of the well-formed `b=` lines, unmodifiable, in order.
        private final List<Bandwidth> bandwidths;

        /// The address of the first `c=` line, or an empty optional when there is none or it is malformed.
        private final Optional<String> connectionAddress;

        /// The typed attributes of each record type looked up so far, each list unmodifiable and in line order.
        private final Map<Class<?>, List<? extends SdpAttribute>> typed = new ConcurrentHashMap<>();

        /// Indexes the lines in one pass.
        private Index(List<SdpLine> lines) {
            var values = new HashMap<String, String>();
            var parsedBandwidths = new ArrayList<Bandwidth>();
            Optional<String> address = null;
            for (var line : lines) {
                switch (line.type()) {
                    case 'a' -> values.putIfAbsent(line.attributeName(), line.attributeValue().orElse(""));
                    case 'b' -> Bandwidth.tryParse(line.value()).ifPresent(parsedBandwidths::add);
                    case 'c' -> {
                        if (address == null) {
                            address = connectionAddressOf(line.value());
                        }
                    }
                    default -> {
                    }
                }
            }
            this.attributeValues = Map.copyOf(values);
            this.bandwidths = List.copyOf(parsedBandwidths);
            this.connectionAddress = address == null ? Optional.empty() : address;
        }
    }
}
