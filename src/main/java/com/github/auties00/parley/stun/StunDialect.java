package com.github.auties00.parley.stun;

import com.github.auties00.parley.stun.StunAttribute.Fingerprint;
import com.github.auties00.parley.stun.StunAttribute.MessageIntegrity;
import com.github.auties00.parley.stun.StunAttribute.MessageIntegritySha256;

import java.util.Arrays;
import java.util.Objects;

/// The STUN vocabulary of one socket or tunnel: the methods it names, the attribute types it understands beyond the
/// ones Parley models, the [StunAttributeCodec]s of its own attributes, and the cookie its messages carry.
///
/// A dialect is an immutable value an application gives each place it reads STUN, never a global registry, so the
/// same number can mean different things in different places: a control protocol tunnelled inside a data channel may
/// use method `0x004` and attribute `0xC012` for its own purposes while a TURN socket of the same process reads
/// `0x004` as a Refresh. [#RFC8489] is the vocabulary of RFC 8489, RFC 8656 and RFC 8445, which every component of
/// Parley reads with unless told otherwise; [#builder(StunDialect)] extends one.
///
/// {@snippet lang = java :
/// var tunnel = StunDialect.builder(StunDialect.RFC8489)
///         .method(0x004, "RENEW")              // the tunnel's own meaning of 0x004
///         .method(0x0C1, "PING")
///         .knownAttribute(0xC011)              // understood, kept as raw bytes
///         .codec(0xC012, sessionCodec)         // the tunnel's StunAttributeCodec
///         .build();
/// var message = StunMessage.decode(packet, tunnel);
/// }
///
/// # What a dialect changes
///
/// - **Methods:** every 12-bit method decodes whatever the dialect, so a dialect's methods only give their names,
///   which [#methodName(StunMethod)] and the message's `toString` use, and make [#isKnownMethod(StunMethod)] true.
/// - **Attributes:** a type with a codec decodes to the codec's [StunAttribute.Custom], replacing what Parley would
///   decode for it; a type declared known decodes to a [StunAttribute.Unknown] that
///   [StunMessage#unknownComprehensionRequired()] does not list. `MESSAGE-INTEGRITY`, `MESSAGE-INTEGRITY-SHA256` and
///   `FINGERPRINT` keep their meaning in every dialect, since the message format is defined by them.
/// - **Cookie:** decoding checks the 32 bits at offset 4 against the dialect's cookie, or accepts any value.
///
/// # Cost
///
/// A decode resolves each method and attribute in constant time without allocating: the RFC numbers through a
/// `switch`, the dialect's own through a two-level table indexed by the number, and any other method through the
/// cache of [StunMethod#of(int)].
///
/// # Threading
///
/// Immutable, and safe for use by several threads at once; its codecs are called concurrently (see
/// [StunAttributeCodec]).
///
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.rfc-editor.org/rfc/rfc3489.html RFC 3489: STUN - Simple Traversal of User Datagram Protocol (UDP) Through Network Address Translators (NATs)
public final class StunDialect {
    /// The number of pages of the method table, each covering 256 of the 4,096 method numbers.
    private static final int METHOD_PAGES = (StunMethod.MAX_CODE + 1) >>> 8;

    /// The number of pages of the attribute table, each covering 256 of the 65,536 attribute types.
    private static final int ATTRIBUTE_PAGES = 256;

    /// The vocabulary of RFC 8489 and of the STUN usages Parley implements: the Binding and TURN methods, the
    /// attributes of STUN, of long-term credentials, of ICE and of TURN, and the required magic cookie.
    public static final StunDialect RFC8489 = new StunDialect(new MethodEntry[METHOD_PAGES][],
            new AttributeEntry[ATTRIBUTE_PAGES][], StunMessage.MAGIC_COOKIE, true, 0, 0);

    /// The methods the dialect names, by the high four bits of their number, then the low eight; a page without an
    /// entry is `null`.
    private final MethodEntry[][] methods;

    /// The attribute types the dialect declares, by the high eight bits of their type, then the low eight; a page
    /// without an entry is `null`.
    private final AttributeEntry[][] attributes;

    /// The cookie at offset 4 of the dialect's messages.
    private final int cookie;

    /// Whether a message with another cookie fails to decode.
    private final boolean cookieRequired;

    /// The number of methods the dialect names.
    private final int methodCount;

    /// The number of attribute types the dialect declares.
    private final int attributeCount;

    /// Creates a dialect from its tables, which it takes without copying.
    private StunDialect(MethodEntry[][] methods, AttributeEntry[][] attributes, int cookie, boolean cookieRequired,
                        int methodCount, int attributeCount) {
        this.methods = methods;
        this.attributes = attributes;
        this.cookie = cookie;
        this.cookieRequired = cookieRequired;
        this.methodCount = methodCount;
        this.attributeCount = attributeCount;
    }

    /// {@return a builder that starts from `base`'s methods, attributes, codecs and cookie}
    ///
    /// @param base the dialect to extend, such as [#RFC8489]
    public static Builder builder(StunDialect base) {
        return new Builder(Objects.requireNonNull(base, "base cannot be null"));
    }

    /// {@return the cookie the dialect's messages carry at offset 4, [StunMessage#MAGIC_COOKIE] in [#RFC8489]}
    ///
    /// A message decoded with the dialect keeps the cookie it carried, and the responses built from it echo that
    /// cookie; a message built locally takes the dialect's cookie through [StunMessage#withDialect(StunDialect)].
    public int cookie() {
        return cookie;
    }

    /// {@return whether a message whose cookie is not [#cookie()] fails to decode with this dialect}
    public boolean cookieRequired() {
        return cookieRequired;
    }

    /// {@return whether the dialect names `method`: an RFC 8489 or RFC 8656 method, or one given to
    /// [Builder#method(int,String)]}
    ///
    /// @param method the method
    public boolean isKnownMethod(StunMethod method) {
        Objects.requireNonNull(method, "method cannot be null");
        return StunMethod.standard(method.code()) != null || methodEntry(method.code()) != null;
    }

    /// {@return the name the dialect gives `method`, or [StunMethod#toString()] when it gives none}
    ///
    /// @param method the method
    public String methodName(StunMethod method) {
        Objects.requireNonNull(method, "method cannot be null");
        var entry = methodEntry(method.code());
        return entry != null ? entry.name : method.toString();
    }

    /// {@return whether a message read with this dialect understands attribute `type`: one Parley models, or one the
    /// dialect declares known or has a codec for}
    ///
    /// @param type the 16-bit attribute type
    public boolean isKnownAttribute(int type) {
        return StandardStunAttributes.isStandard(type) || attributeEntry(type) != null;
    }

    /// {@return whether the dialect has a codec for attribute `type`}
    ///
    /// @param type the 16-bit attribute type
    public boolean hasCodec(int type) {
        var entry = attributeEntry(type);
        return entry != null && entry.codec != null;
    }

    /// {@return the method numbered `code`, the dialect's instance when it names one}
    StunMethod method(int code) {
        var standard = StunMethod.standard(code);
        if (standard != null) {
            return standard;
        }
        var entry = methodEntry(code);
        return entry != null ? entry.method : StunMethod.of(code);
    }

    /// {@return the dialect's entry for method number `code`, or `null`}
    private MethodEntry methodEntry(int code) {
        if (code < 0 || code > StunMethod.MAX_CODE) {
            return null;
        }
        var page = methods[code >>> 8];
        return page == null ? null : page[code & 0xFF];
    }

    /// {@return the dialect's entry for attribute `type`, or `null` when it declares nothing for it}
    AttributeEntry attributeEntry(int type) {
        if (type < 0 || type > 0xFFFF) {
            return null;
        }
        var page = attributes[type >>> 8];
        return page == null ? null : page[type & 0xFF];
    }

    /// {@return the codec of attribute `type`, or `null` when the dialect has none}
    StunAttributeCodec<?> codec(int type) {
        var entry = attributeEntry(type);
        return entry == null ? null : entry.codec;
    }

    /// {@return the cookie and the number of methods and attribute types the dialect adds}
    @Override
    public String toString() {
        return "StunDialect[cookie=0x" + Integer.toHexString(cookie) + (cookieRequired ? " required" : " optional")
                + ", methods=" + methodCount + ", attributes=" + attributeCount + "]";
    }

    /// A method the dialect names, with its shared instance.
    ///
    /// @param method the method
    /// @param name   its name
    private record MethodEntry(StunMethod method, String name) {
    }

    /// An attribute type the dialect declares.
    ///
    /// @param type  the attribute type
    /// @param codec its codec, or `null` when the type is only declared known
    record AttributeEntry(int type, StunAttributeCodec<?> codec) {
    }

    /// Builds a [StunDialect].
    ///
    /// A later call for the same method or attribute type replaces the earlier one, including one the base dialect
    /// made; [#knownAttribute(int)] after [#codec(int,StunAttributeCodec)] removes the codec.
    public static final class Builder {
        /// The method table being built, its pages copied on first write.
        private final MethodEntry[][] methods;

        /// The attribute table being built, its pages copied on first write.
        private final AttributeEntry[][] attributes;

        /// Which pages of [#methods] are this builder's own copies.
        private final boolean[] ownMethodPages = new boolean[METHOD_PAGES];

        /// Which pages of [#attributes] are this builder's own copies.
        private final boolean[] ownAttributePages = new boolean[ATTRIBUTE_PAGES];

        /// The cookie.
        private int cookie;

        /// Whether the cookie is required.
        private boolean cookieRequired;

        /// The number of named methods.
        private int methodCount;

        /// The number of declared attribute types.
        private int attributeCount;

        /// Creates a builder from a base dialect.
        private Builder(StunDialect base) {
            this.methods = base.methods.clone();
            this.attributes = base.attributes.clone();
            this.cookie = base.cookie;
            this.cookieRequired = base.cookieRequired;
            this.methodCount = base.methodCount;
            this.attributeCount = base.attributeCount;
        }

        /// Names a method, or renames one, such as an RFC method a tunnelled protocol reuses with its own meaning.
        ///
        /// @param code the 12-bit method number
        /// @param name the name, as [StunDialect#methodName(StunMethod)] reports it
        /// @return this builder
        /// @throws IllegalArgumentException if `code` is outside `0x000..0xFFF` or `name` is blank
        public Builder method(int code, String name) {
            Objects.requireNonNull(name, "name cannot be null");
            if (name.isBlank()) {
                throw new IllegalArgumentException("blank STUN method name");
            }
            var method = StunMethod.of(code);
            var page = methodPage(code >>> 8);
            if (page[code & 0xFF] == null) {
                methodCount++;
            }
            page[code & 0xFF] = new MethodEntry(method, name);
            return this;
        }

        /// Declares an attribute type understood, so [StunMessage#unknownComprehensionRequired()] does not list it
        /// and a component that refuses unknown comprehension-required attributes accepts it; its value is kept as
        /// a [StunAttribute.Unknown]. It removes a codec given to the type before.
        ///
        /// @param type the 16-bit attribute type
        /// @return this builder
        /// @throws IllegalArgumentException if `type` is outside `0x0000..0xFFFF`
        public Builder knownAttribute(int type) {
            return putAttribute(type, null);
        }

        /// Gives an attribute type a codec, so a message decoded with the dialect holds the codec's
        /// [StunAttribute.Custom] for it and a message encoded with the dialect writes its custom attributes of that
        /// type through it. The codec replaces what Parley decodes for a type it models.
        ///
        /// @param type  the 16-bit attribute type
        /// @param codec the codec
        /// @param <T>   the attribute the codec decodes
        /// @return this builder
        /// @throws IllegalArgumentException if `type` is outside `0x0000..0xFFFF`, or is `MESSAGE-INTEGRITY`,
        ///                                  `MESSAGE-INTEGRITY-SHA256` or `FINGERPRINT`, which keep their meaning
        public <T extends StunAttribute.Custom> Builder codec(int type, StunAttributeCodec<T> codec) {
            Objects.requireNonNull(codec, "codec cannot be null");
            if (type == MessageIntegrity.TYPE || type == MessageIntegritySha256.TYPE || type == Fingerprint.TYPE) {
                throw new IllegalArgumentException("the integrity and fingerprint attributes take no codec: 0x"
                        + Integer.toHexString(type));
            }
            return putAttribute(type, codec);
        }

        /// Sets the cookie of the dialect's messages: the magic cookie of RFC 8489 by default, or a proprietary
        /// value; not required for legacy RFC 3489 agents, whose messages hold the first 32 bits of a 128-bit
        /// transaction id there.
        ///
        /// The XOR address attributes keep mixing in [StunMessage#MAGIC_COOKIE], the value RFC 8489 defines them
        /// with, whatever the dialect's cookie.
        ///
        /// @param cookie   the 32 bits at offset 4
        /// @param required whether a message with another value fails to decode; when it does not, any value is
        ///                 accepted
        /// @return this builder
        /// @spec https://www.rfc-editor.org/rfc/rfc3489.html RFC 3489: STUN - Simple Traversal of User Datagram Protocol (UDP) Through Network Address Translators (NATs)
        public Builder cookie(int cookie, boolean required) {
            this.cookie = cookie;
            this.cookieRequired = required;
            return this;
        }

        /// {@return a new dialect with these settings}
        public StunDialect build() {
            var dialect = new StunDialect(methods.clone(), attributes.clone(), cookie, cookieRequired, methodCount,
                    attributeCount);
            // the dialect shares the pages written so far, so a later call copies a page again before writing it
            Arrays.fill(ownMethodPages, false);
            Arrays.fill(ownAttributePages, false);
            return dialect;
        }

        /// Records an attribute entry.
        private Builder putAttribute(int type, StunAttributeCodec<?> codec) {
            if (type < 0 || type > 0xFFFF) {
                throw new IllegalArgumentException("STUN attribute type out of range: 0x" + Integer.toHexString(type));
            }
            var page = attributePage(type >>> 8);
            if (page[type & 0xFF] == null) {
                attributeCount++;
            }
            page[type & 0xFF] = new AttributeEntry(type, codec);
            return this;
        }

        /// {@return the builder's own copy of method page `index`}
        private MethodEntry[] methodPage(int index) {
            if (!ownMethodPages[index]) {
                var page = methods[index];
                methods[index] = page == null ? new MethodEntry[256] : page.clone();
                ownMethodPages[index] = true;
            }
            return methods[index];
        }

        /// {@return the builder's own copy of attribute page `index`}
        private AttributeEntry[] attributePage(int index) {
            if (!ownAttributePages[index]) {
                var page = attributes[index];
                attributes[index] = page == null ? new AttributeEntry[256] : page.clone();
                ownAttributePages[index] = true;
            }
            return attributes[index];
        }
    }
}
