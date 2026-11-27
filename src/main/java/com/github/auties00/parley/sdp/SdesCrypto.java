package com.github.auties00.parley.sdp;

import com.github.auties00.parley.bytes.CharScans;
import com.github.auties00.srtp.SrtpCryptoSuite;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// One SDES `a=crypto` attribute: the tag, the SRTP crypto suite and the inline master key and salt that the sender
/// protects its media with.
///
/// ```text
/// a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20|1:4
/// ```
///
/// The base64 text after `inline:` is the master key followed by the master salt, whose lengths the suite fixes. The
/// lifetime and the MKI after it (`|2^20|1:4`) are kept, and [#value()] writes them back. An MKI makes every SRTP and
/// SRTCP packet carry the key's identifier, which the SRTP transports of this library cannot key: [#tryParse(String)]
/// skips such a line and `SrtpTransport` refuses one, so a peer that requires an MKI is turned down during negotiation
/// instead of failing the authentication of every packet later. A transport keyed by a line with a lifetime stops
/// using the key for SRTP once one SRTP packet less than the lifetime used it, and for SRTCP once one SRTCP packet
/// less used it, since RFC 4568 requires each count to stay below the lifetime. A line that lists several keys is
/// rejected.
///
/// The session parameters after the key parameters are kept verbatim, in order, and checked against RFC 4568
/// section 6.3: `KDR=<n>` (a key derivation rate of `2^n` packets, `n` from 1 to 24), `UNENCRYPTED_SRTP`,
/// `UNENCRYPTED_SRTCP`, `UNAUTHENTICATED_SRTP`, `FEC_ORDER=FEC_SRTP|SRTP_FEC`, `FEC_KEY=<key-params>` and `WSH=<n>`
/// (a replay window of at least 64 packets), each at most once. A parameter whose name starts with `-` is optional
/// and kept without meaning; any other parameter is mandatory, so a line carrying one this class does not know is
/// invalid. [#keyDerivationRate()], [#unencryptedSrtp()], [#unencryptedSrtcp()], [#unauthenticatedSrtp()] and
/// [#windowSizeHint()] read them, and [#isKeyable()] tells whether the SRTP transports of this library can honour
/// them all.
///
/// A line pairs with a media direction: this side's own line keys what it sends, the peer's line what it receives.
/// Both are typed the same, so a transport takes them as two named arguments rather than four byte arrays:
///
/// {@snippet lang = java :
/// var local = SdesCrypto.generate(1, SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80);
/// // signal "a=crypto:" + local.value(), read the peer's line from its answer
/// var remote = SdesCrypto.tryParse(remoteAttributeValue).orElseThrow();
/// transport.establishSdes(remoteAddress, local, remote);
/// }
///
/// The key material is secret: the record copies it in and out, and [#toString()] leaves it out.
///
/// Only the suites the SDES crypto-suite registry names are read from SDP, by their exact, upper-case names:
/// `AES_CM_128_HMAC_SHA1_80` and `AES_CM_128_HMAC_SHA1_32` (RFC 4568), `AES_256_CM_HMAC_SHA1_80` and
/// `AES_256_CM_HMAC_SHA1_32` (RFC 6188), `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` (RFC 7714). The suites without
/// encryption, such as [SrtpCryptoSuite#NULL_HMAC_SHA1_80], have no SDES name: a peer cannot select them through an
/// `a=crypto` line, so media is never sent in the clear because of one, while code may still build an attribute with
/// such a suite to key a transport directly.
///
/// @param tag               the decimal tag that pairs an answer line with the offer line it accepts, from `0` to
///                          `999999999`, the nine digits RFC 4568 allows
/// @param suite             the crypto suite
/// @param keySalt           the master key followed by the master salt, exactly
///                          [SrtpCryptoSuite#masterKeyLength()] plus [SrtpCryptoSuite#masterSaltLength()] bytes
/// @param lifetime          the bound on the SRTP packets, and apart from them the SRTCP packets, the key may
///                          protect, each count staying below it, positive, or empty for the suite's own limit
/// @param mki               the master key identifier every packet protected with the key carries, or empty for none
/// @param sessionParameters the session parameters after the key parameters, unmodifiable, in order
/// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
/// @spec https://www.rfc-editor.org/rfc/rfc6188.html RFC 6188: The Use of AES-192 and AES-256 in Secure RTP
/// @spec https://www.rfc-editor.org/rfc/rfc7714.html RFC 7714: AES-GCM Authenticated Encryption in the Secure Real-time Transport Protocol (SRTP)
public record SdesCrypto(int tag, SrtpCryptoSuite suite, byte[] keySalt, OptionalLong lifetime, Optional<Mki> mki,
                         List<String> sessionParameters) {
    /// The source of fresh SDES keys.
    private static final SecureRandom RANDOM = new SecureRandom();

    /// The largest exponent of a `2^n` lifetime: every SDES suite protects at most `2^48` SRTP packets (RFC 4568
    /// section 6.2, RFC 6188, RFC 7714), and a larger lifetime makes the whole attribute invalid (section 6.1).
    private static final int MAX_LIFETIME_EXPONENT = 48;

    /// The largest lifetime, `2^48` packets.
    private static final long MAX_LIFETIME = 1L << MAX_LIFETIME_EXPONENT;

    /// The smallest `KDR` exponent, from RFC 4568 section 6.3.1.
    private static final int MIN_KDR = 1;

    /// The largest `KDR` exponent, from RFC 4568 section 6.3.1.
    private static final int MAX_KDR = 24;

    /// The smallest window size hint, from RFC 4568 section 6.3.6.
    private static final int MIN_WSH = 64;

    /// The largest tag, nine digits as RFC 4568's `tag = 1*9DIGIT` allows.
    private static final int MAX_TAG = 999_999_999;

    /// The suites of the SDES crypto-suite registry this library implements, by their SDP names.
    private static final Map<String, SrtpCryptoSuite> SDES_SUITES = Map.of(
            "AES_CM_128_HMAC_SHA1_80", SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80,
            "AES_CM_128_HMAC_SHA1_32", SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_32,
            "AES_256_CM_HMAC_SHA1_80", SrtpCryptoSuite.AES_256_CM_HMAC_SHA1_80,
            "AES_256_CM_HMAC_SHA1_32", SrtpCryptoSuite.AES_256_CM_HMAC_SHA1_32,
            "AEAD_AES_128_GCM", SrtpCryptoSuite.AEAD_AES_128_GCM,
            "AEAD_AES_256_GCM", SrtpCryptoSuite.AEAD_AES_256_GCM);

    /// Creates an attribute, copying the key material and the session parameters.
    ///
    /// @param tag               the tag
    /// @param suite             the crypto suite
    /// @param keySalt           the master key followed by the master salt
    /// @param lifetime          the bound each of the SRTP and SRTCP packet counts stays below, or empty
    /// @param mki               the master key identifier, or empty
    /// @param sessionParameters the session parameters
    /// @throws IllegalArgumentException if `tag` is negative or longer than nine digits, the key material does not have
    ///                                  the suite's length, the lifetime is not positive or exceeds the suites'
    ///                                  `2^48` packets, or a session parameter is blank, holds white space, is
    ///                                  malformed, repeats an earlier one, or is a mandatory parameter RFC 4568 does
    ///                                  not define
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    public SdesCrypto {
        Objects.requireNonNull(suite, "suite cannot be null");
        keySalt = Objects.requireNonNull(keySalt, "keySalt cannot be null").clone();
        Objects.requireNonNull(lifetime, "lifetime cannot be null");
        Objects.requireNonNull(mki, "mki cannot be null");
        sessionParameters = List.copyOf(sessionParameters);
        if (tag < 0 || tag > MAX_TAG) {
            throw new IllegalArgumentException("tag out of range: " + tag);
        }
        if (lifetime.isPresent() && (lifetime.getAsLong() <= 0 || lifetime.getAsLong() > MAX_LIFETIME)) {
            throw new IllegalArgumentException("lifetime must be positive and at most 2^48: " + lifetime.getAsLong());
        }
        var expected = suite.masterKeyLength() + suite.masterSaltLength();
        if (keySalt.length != expected) {
            throw new IllegalArgumentException(suite + " needs " + expected + " bytes of key and salt, got "
                    + keySalt.length);
        }
        checkSessionParameters(sessionParameters);
    }

    /// Checks every session parameter against RFC 4568 section 6.3.
    ///
    /// @throws IllegalArgumentException if a parameter is blank, holds white space, is malformed, repeats an earlier
    ///                                  one, or is a mandatory parameter the RFC does not define
    private static void checkSessionParameters(List<String> sessionParameters) {
        var seen = EnumSet.noneOf(SessionParameter.class);
        for (var parameter : sessionParameters) {
            if (parameter.isBlank() || CharScans.hasWhitespace(parameter)) {
                throw new IllegalArgumentException("malformed session parameter: " + redacted(parameter));
            }
            if (parameter.charAt(0) == '-') {
                continue;
            }
            var known = SessionParameter.of(parameter)
                    .orElseThrow(() -> new IllegalArgumentException("unknown mandatory session parameter: "
                            + redacted(parameter)));
            if (!seen.add(known)) {
                throw new IllegalArgumentException("repeated session parameter: " + redacted(parameter));
            }
            known.check(parameter);
        }
    }

    /// {@return a session parameter as messages and [#toString()] may quote it: a `FEC_KEY`, or any parameter that
    /// carries `inline:` key material, keeps only its name}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html#section-6.3.6 RFC 4568 section 6.3.6: FEC_KEY
    private static String redacted(String parameter) {
        var equals = parameter.indexOf('=');
        var name = equals < 0 ? parameter : parameter.substring(0, equals);
        if (name.strip().equalsIgnoreCase("FEC_KEY") || parameter.toLowerCase(Locale.ROOT).contains("inline:")) {
            return equals < 0 && !name.strip().equalsIgnoreCase("FEC_KEY") ? "<redacted>"
                    : equals < 0 ? parameter : name + "=<redacted>";
        }
        return parameter;
    }

    /// The session parameters RFC 4568 section 6.3 defines.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    private enum SessionParameter {
        /// `KDR=<n>`, the key derivation rate `2^n`, `n` from 1 to 24.
        KDR(true),
        /// `UNENCRYPTED_SRTP`: RTP payloads are sent in the clear.
        UNENCRYPTED_SRTP(false),
        /// `UNENCRYPTED_SRTCP`: RTCP is sent in the clear, with the SRTCP encryption flag cleared.
        UNENCRYPTED_SRTCP(false),
        /// `UNAUTHENTICATED_SRTP`: RTP carries no authentication tag.
        UNAUTHENTICATED_SRTP(false),
        /// `FEC_ORDER=FEC_SRTP|SRTP_FEC`, whether forward error correction is applied before or after SRTP.
        FEC_ORDER(true),
        /// `FEC_KEY=<key-params>`, the master key of a separate FEC stream.
        FEC_KEY(true),
        /// `WSH=<n>`, the smallest replay window the receiver should keep, at least 64.
        WSH(true);

        /// Whether the parameter takes a `=<value>`.
        private final boolean valued;

        /// Creates a constant.
        SessionParameter(boolean valued) {
            this.valued = valued;
        }

        /// {@return the defined parameter `text` names, ignoring case as ABNF string literals do, or an empty
        /// optional for any other name}
        private static Optional<SessionParameter> of(String text) {
            var equals = text.indexOf('=');
            var name = (equals < 0 ? text : text.substring(0, equals)).toUpperCase(Locale.ROOT);
            for (var candidate : values()) {
                if (candidate.name().equals(name)) {
                    return Optional.of(candidate);
                }
            }
            return Optional.empty();
        }

        /// {@return the value after `=`, or `null` when there is none}
        private static String valueText(String text) {
            var equals = text.indexOf('=');
            return equals < 0 ? null : text.substring(equals + 1);
        }

        /// Checks the syntax of `text`, a parameter this constant names.
        ///
        /// @throws IllegalArgumentException if the value is missing, unexpected or out of range
        private void check(String text) {
            var value = valueText(text);
            if (!valued) {
                if (value != null) {
                    throw new IllegalArgumentException(name() + " takes no value: " + redacted(text));
                }
                return;
            }
            if (value == null || value.isEmpty()) {
                throw new IllegalArgumentException(name() + " needs a value: " + redacted(text));
            }
            switch (this) {
                case KDR -> {
                    // RFC 4568 section 6.3.1: leading zeroes MUST NOT be used
                    if (value.length() > 1 && value.charAt(0) == '0') {
                        throw new IllegalArgumentException("KDR with a leading zero: " + redacted(text));
                    }
                    var rate = decimal(value, 2);
                    if (rate < MIN_KDR || rate > MAX_KDR) {
                        throw new IllegalArgumentException("KDR out of range: " + redacted(text));
                    }
                }
                case FEC_ORDER -> {
                    if (!value.equalsIgnoreCase("FEC_SRTP") && !value.equalsIgnoreCase("SRTP_FEC")) {
                        throw new IllegalArgumentException("unknown FEC_ORDER: " + redacted(text));
                    }
                }
                case FEC_KEY -> {
                    if (!value.regionMatches(true, 0, "inline:", 0, "inline:".length())) {
                        throw new IllegalArgumentException("malformed FEC_KEY");
                    }
                }
                case WSH -> {
                    // RFC 4568 section 6.3.6: leading zeroes MUST NOT be used
                    if (value.length() > 1 && value.charAt(0) == '0') {
                        throw new IllegalArgumentException("WSH with a leading zero: " + redacted(text));
                    }
                    if (saturatedDecimal(value) < MIN_WSH) {
                        throw new IllegalArgumentException("WSH below " + MIN_WSH + ": " + redacted(text));
                    }
                }
                default -> throw new AssertionError(this);
            }
        }

        /// {@return the value of an unsigned decimal of at most `digits` digits}
        ///
        /// @throws IllegalArgumentException if `text` is empty, longer, or holds anything but ASCII digits
        private static int decimal(String text, int digits) {
            if (text.isEmpty() || text.length() > digits) {
                throw new IllegalArgumentException("malformed session parameter value: " + redacted(text));
            }
            var result = 0;
            for (var index = 0; index < text.length(); index++) {
                var digit = text.charAt(index) - '0';
                if (digit < 0 || digit > 9) {
                    throw new IllegalArgumentException("malformed session parameter value: " + redacted(text));
                }
                result = result * 10 + digit;
            }
            return result;
        }

        /// {@return the value of an unsigned decimal of any length, or [Integer#MAX_VALUE] when it is larger}
        ///
        /// @throws IllegalArgumentException if `text` is empty or holds anything but ASCII digits
        private static int saturatedDecimal(String text) {
            if (text.isEmpty()) {
                throw new IllegalArgumentException("malformed session parameter value: " + redacted(text));
            }
            var result = 0L;
            for (var index = 0; index < text.length(); index++) {
                var digit = text.charAt(index) - '0';
                if (digit < 0 || digit > 9) {
                    throw new IllegalArgumentException("malformed session parameter value: " + redacted(text));
                }
                result = Math.min(result * 10 + digit, Integer.MAX_VALUE);
            }
            return (int) result;
        }
    }

    /// {@return the value of the defined session parameter `parameter`, the empty string for a flag, or `null` when
    /// the line does not carry it}
    private String sessionParameter(SessionParameter parameter) {
        for (var text : sessionParameters) {
            if (text.charAt(0) != '-' && SessionParameter.of(text).orElse(null) == parameter) {
                var value = SessionParameter.valueText(text);
                return value == null ? "" : value;
            }
        }
        return null;
    }

    /// {@return the number of packets between two derivations of the session keys, `2^n` for a `KDR=<n>` session
    /// parameter, or an empty optional when the keys are derived once}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
    public OptionalLong keyDerivationRate() {
        var value = sessionParameter(SessionParameter.KDR);
        return value == null ? OptionalLong.empty() : OptionalLong.of(1L << Integer.parseInt(value));
    }

    /// {@return whether the line carries `UNENCRYPTED_SRTP`: RTP payloads are authenticated but not encrypted}
    public boolean unencryptedSrtp() {
        return sessionParameter(SessionParameter.UNENCRYPTED_SRTP) != null;
    }

    /// {@return whether the line carries `UNENCRYPTED_SRTCP`: RTCP is authenticated but not encrypted, and its
    /// SRTCP encryption flag is clear}
    public boolean unencryptedSrtcp() {
        return sessionParameter(SessionParameter.UNENCRYPTED_SRTCP) != null;
    }

    /// {@return whether the line carries `UNAUTHENTICATED_SRTP`: RTP packets carry no authentication tag, while
    /// SRTCP stays authenticated}
    public boolean unauthenticatedSrtp() {
        return sessionParameter(SessionParameter.UNAUTHENTICATED_SRTP) != null;
    }

    /// {@return the smallest replay window, in packets, the sender asks the receiver to keep, from `WSH=<n>` and
    /// capped at [Integer#MAX_VALUE], or an empty optional when the line does not say}
    public OptionalInt windowSizeHint() {
        var value = sessionParameter(SessionParameter.WSH);
        return value == null ? OptionalInt.empty() : OptionalInt.of(SessionParameter.saturatedDecimal(value));
    }

    /// {@return whether the SRTP transports of this library can honour every parameter of the line}
    ///
    /// They cannot honour an MKI, a separate FEC key (`FEC_KEY`), forward error correction applied after SRTP
    /// (`FEC_ORDER=SRTP_FEC`), or `UNENCRYPTED_SRTP`, `UNENCRYPTED_SRTCP` or `UNAUTHENTICATED_SRTP` under an AES-GCM
    /// suite, whose authenticated encryption has no unencrypted or unauthenticated form in this library. A window
    /// size hint is advice and never makes a line unusable.
    public boolean isKeyable() {
        if (mki.isPresent() || sessionParameter(SessionParameter.FEC_KEY) != null) {
            return false;
        }
        var order = sessionParameter(SessionParameter.FEC_ORDER);
        if (order != null && order.equalsIgnoreCase("SRTP_FEC")) {
            return false;
        }
        return !suite.policy().isAead() || !(unencryptedSrtp() || unencryptedSrtcp() || unauthenticatedSrtp());
    }

    /// Creates an attribute without lifetime or MKI, copying the key material and the session parameters.
    ///
    /// @param tag               the tag
    /// @param suite             the crypto suite
    /// @param keySalt           the master key followed by the master salt
    /// @param sessionParameters the session parameters
    /// @throws IllegalArgumentException if `tag` is negative or longer than nine digits, the key material does not have
    ///                                  the suite's length, or a session parameter is blank or holds white space
    public SdesCrypto(int tag, SrtpCryptoSuite suite, byte[] keySalt, List<String> sessionParameters) {
        this(tag, suite, keySalt, OptionalLong.empty(), Optional.empty(), sessionParameters);
    }

    /// Creates an attribute without lifetime, MKI or session parameters, copying the key material.
    ///
    /// @param tag     the tag
    /// @param suite   the crypto suite
    /// @param keySalt the master key followed by the master salt
    /// @throws IllegalArgumentException if `tag` is negative or longer than nine digits, or the key material does not
    ///                                  have the suite's length
    public SdesCrypto(int tag, SrtpCryptoSuite suite, byte[] keySalt) {
        this(tag, suite, keySalt, List.of());
    }

    /// Parses the value of an `a=crypto` attribute, lifetime and MKI included.
    ///
    /// @param value the text after `a=crypto:`
    /// @return the attribute
    /// @throws IllegalArgumentException if the value has no tag, suite or `inline:` key, the tag is not one to nine
    ///                                  decimal digits without a leading zero, the suite is not a registered SDES
    ///                                  name of a suite this library implements, spelled exactly, the key is not
    ///                                  base64 of the suite's length, the lifetime is malformed (a leading zero
    ///                                  included) or exceeds `2^48` packets, the MKI is malformed (a leading zero in
    ///                                  its value or length included), the line lists more than one
    ///                                  key, or a session parameter is one the constructor rejects
    public static SdesCrypto parse(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        var tokens = SdpPatterns.WHITESPACE.split(value.trim());
        if (tokens.length < 3 || !tokens[2].regionMatches(true, 0, "inline:", 0, "inline:".length())) {
            throw new IllegalArgumentException("malformed crypto attribute: it needs a tag, a suite and an inline: key");
        }
        var tagText = tokens[0];
        if (tagText.isEmpty() || tagText.length() > 9 || !CharScans.isDecimalDigits(tagText)) {
            throw new IllegalArgumentException("malformed crypto tag: not one to nine decimal digits");
        }
        // RFC 4568 section 4.1: leading zeroes MUST NOT be used
        if (tagText.length() > 1 && tagText.charAt(0) == '0') {
            throw new IllegalArgumentException("malformed crypto tag: a leading zero");
        }
        var tag = Integer.parseInt(tagText);
        var suite = SDES_SUITES.get(tokens[1]);
        if (suite == null) {
            // a token outside the suite grammar may be misplaced key material, so only a suite name is quoted
            throw new IllegalArgumentException(isSuiteName(tokens[1])
                    ? "unsupported crypto suite " + tokens[1] : "unsupported crypto suite: not a suite name");
        }
        var keyParams = tokens[2].substring("inline:".length());
        if (keyParams.indexOf(';') >= 0) {
            throw new IllegalArgumentException("a crypto attribute with more than one key is not supported");
        }
        var fields = keyParams.split("\\|", -1);
        if (fields.length > 3) {
            throw new IllegalArgumentException("malformed crypto key parameters: " + fields.length
                    + " fields where at most a key, a lifetime and an MKI fit");
        }
        byte[] material;
        try {
            material = Base64.getDecoder().decode(fields[0]);
        } catch (IllegalArgumentException exception) {
            // the decoder's message quotes a character of the key, so it is not chained
            throw new IllegalArgumentException("malformed crypto key: not base64");
        }
        var lifetime = OptionalLong.empty();
        var mki = Optional.<Mki>empty();
        for (var index = 1; index < fields.length; index++) {
            var field = fields[index];
            if (field.indexOf(':') >= 0 && index == fields.length - 1) {
                mki = Optional.of(Mki.parse(field));
            } else if (index == 1 && field.indexOf(':') < 0) {
                lifetime = OptionalLong.of(parseLifetime(field));
            } else {
                throw new IllegalArgumentException("malformed crypto key parameters: field " + (index + 1)
                        + " is neither a lifetime nor an MKI");
            }
        }
        return new SdesCrypto(tag, suite, material, lifetime, mki, Arrays.asList(tokens).subList(3, tokens.length));
    }

    /// {@return whether `token` follows the `srtp-crypto-suite` grammar, letters, digits and underscores}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    private static boolean isSuiteName(String token) {
        for (var index = 0; index < token.length(); index++) {
            var character = token.charAt(index);
            if (!(character >= 'A' && character <= 'Z') && !(character >= 'a' && character <= 'z')
                    && !(character >= '0' && character <= '9') && character != '_') {
                return false;
            }
        }
        return !token.isEmpty();
    }

    /// {@return the packet count of a lifetime, decimal or `2^<exponent>`}
    private static long parseLifetime(String text) {
        var digitsStart = text.startsWith("2^") ? 2 : 0;
        if (digitsStart == text.length() || !CharScans.isDecimalDigits(text.substring(digitsStart))) {
            throw new IllegalArgumentException("malformed crypto lifetime");
        }
        // RFC 4568 section 6.1: leading zeroes MUST NOT be used
        if (text.length() - digitsStart > 1 && text.charAt(digitsStart) == '0') {
            throw new IllegalArgumentException("malformed crypto lifetime: a leading zero");
        }
        try {
            long packets;
            if (digitsStart == 2) {
                var exponent = Integer.parseInt(text, 2, text.length(), 10);
                if (exponent < 0 || exponent > MAX_LIFETIME_EXPONENT) {
                    throw new IllegalArgumentException("crypto lifetime out of range");
                }
                packets = 1L << exponent;
            } else {
                packets = Long.parseLong(text);
            }
            if (packets <= 0 || packets > MAX_LIFETIME) {
                throw new IllegalArgumentException("crypto lifetime out of range");
            }
            return packets;
        } catch (NumberFormatException exception) {
            // the parser's message quotes the field, so it is not chained
            throw new IllegalArgumentException("malformed crypto lifetime");
        }
    }

    /// {@return the attribute an `a=crypto` value carries, or an empty optional when it is malformed, names a suite
    /// this library does not support, or carries a parameter its SRTP transports cannot honour}
    ///
    /// Negotiation uses it to skip the lines it cannot use: an offer lists several suites in preference order and the
    /// answerer picks the first one it supports. An answerer must not accept key or session parameters it cannot
    /// honour, so a line that [#parse(String)] reads but that is not [keyable][#isKeyable()] is skipped too.
    ///
    /// @param value the text after `a=crypto:`
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    public static Optional<SdesCrypto> tryParse(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        try {
            return Optional.of(parse(value)).filter(SdesCrypto::isKeyable);
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    /// {@return an attribute with fresh key material from a [SecureRandom], of the lengths the suite defines}
    ///
    /// @param tag   the tag
    /// @param suite the suite
    /// @throws IllegalArgumentException if `tag` is negative or longer than nine digits
    public static SdesCrypto generate(int tag, SrtpCryptoSuite suite) {
        Objects.requireNonNull(suite, "suite cannot be null");
        var material = new byte[suite.masterKeyLength() + suite.masterSaltLength()];
        RANDOM.nextBytes(material);
        return new SdesCrypto(tag, suite, material);
    }

    /// {@return a copy of the key material, the master key followed by the master salt}
    @Override
    public byte[] keySalt() {
        return keySalt.clone();
    }

    /// {@return a copy of the master key, the first [SrtpCryptoSuite#masterKeyLength()] bytes of the key material}
    public byte[] masterKey() {
        return Arrays.copyOfRange(keySalt, 0, suite.masterKeyLength());
    }

    /// {@return a copy of the master salt, the [SrtpCryptoSuite#masterSaltLength()] bytes after the key}
    public byte[] masterSalt() {
        return Arrays.copyOfRange(keySalt, suite.masterKeyLength(), keySalt.length);
    }

    /// {@return the attribute value, `<tag> <suite> inline:<base64>[|<lifetime>][|<mki>:<length>]` followed by the
    /// session parameters}
    ///
    /// A lifetime that is a power of two is written as `2^<exponent>`.
    public String value() {
        var builder = new StringBuilder().append(tag).append(' ').append(suite.name()).append(" inline:")
                .append(Base64.getEncoder().encodeToString(keySalt));
        if (lifetime.isPresent()) {
            var packets = lifetime.getAsLong();
            builder.append('|');
            if (Long.bitCount(packets) == 1) {
                builder.append("2^").append(Long.numberOfTrailingZeros(packets));
            } else {
                builder.append(packets);
            }
        }
        mki.ifPresent(identifier -> builder.append('|').append(identifier.value()).append(':')
                .append(identifier.length()));
        for (var parameter : sessionParameters) {
            builder.append(' ').append(parameter);
        }
        return builder.toString();
    }

    /// {@return whether `other` is an attribute with the same tag, suite, key material, lifetime, MKI and session
    /// parameters}
    ///
    /// @param other the object to compare with
    @Override
    public boolean equals(Object other) {
        return other instanceof SdesCrypto that && tag == that.tag && suite == that.suite
                && MessageDigest.isEqual(keySalt, that.keySalt) && lifetime.equals(that.lifetime)
                && mki.equals(that.mki) && sessionParameters.equals(that.sessionParameters);
    }

    /// {@return a hash code over the tag, the suite, the key material, the lifetime, the MKI and the session
    /// parameters}
    @Override
    public int hashCode() {
        return Objects.hash(tag, suite, Arrays.hashCode(keySalt), lifetime, mki, sessionParameters);
    }

    /// {@return the tag, the suite, the lifetime, the MKI and the session parameters, without the key material}
    @Override
    public String toString() {
        return "SdesCrypto[tag=" + tag + ", suite=" + suite + ", lifetime=" + lifetime + ", mki=" + mki
                + ", sessionParameters=" + sessionParameters.stream().map(SdesCrypto::redacted).toList() + "]";
    }

    /// The master key identifier of an `a=crypto` key, `<value>:<length>`: the value every SRTP and SRTCP packet
    /// protected with the key carries in a field of `length` bytes.
    ///
    /// @param value  the identifier, a non-negative integer that fits in `length` bytes
    /// @param length the length of the MKI field in bytes, from 1 to 128
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    public record Mki(BigInteger value, int length) {
        /// The longest MKI field RFC 4568 allows, in bytes.
        private static final int MAX_LENGTH = 128;

        /// The number of decimal digits of `2^1024 - 1`, the largest value an MKI of [#MAX_LENGTH] bytes holds.
        private static final int MAX_DIGITS = 309;

        /// Creates an identifier.
        ///
        /// @param value  the identifier
        /// @param length the length of the field in bytes
        /// @throws IllegalArgumentException if `length` is outside 1 to 128, or `value` is negative or does not fit in
        ///                                  `length` bytes
        public Mki {
            Objects.requireNonNull(value, "value cannot be null");
            if (length < 1 || length > MAX_LENGTH) {
                throw new IllegalArgumentException("MKI length out of range: " + length);
            }
            if (value.signum() < 0 || value.bitLength() > length * Byte.SIZE) {
                throw new IllegalArgumentException("MKI value " + value + " does not fit in " + length + " bytes");
            }
        }

        /// Creates an identifier whose value fits in a `long`.
        ///
        /// @param value  the identifier
        /// @param length the length of the field in bytes
        /// @throws IllegalArgumentException if `length` is outside 1 to 128, or `value` is negative or does not fit in
        ///                                  `length` bytes
        public Mki(long value, int length) {
            this(BigInteger.valueOf(value), length);
        }

        /// {@return the identifier of a `<value>:<length>` key parameter}
        private static Mki parse(String text) {
            var colon = text.indexOf(':');
            var value = text.substring(0, colon);
            var length = text.substring(colon + 1);
            if (value.isEmpty() || !CharScans.isDecimalDigits(value)
                    || length.isEmpty() || length.length() > 3 || !CharScans.isDecimalDigits(length)) {
                throw new IllegalArgumentException("malformed crypto MKI");
            }
            // RFC 4568 section 6.1: leading zeroes MUST NOT be used in the MKI value or length
            if ((value.length() > 1 && value.charAt(0) == '0') || (length.length() > 1 && length.charAt(0) == '0')) {
                throw new IllegalArgumentException("malformed crypto MKI: a leading zero");
            }
            // a longer value cannot fit in the longest field, and parsing it would only cost time
            if (value.length() > MAX_DIGITS) {
                throw new IllegalArgumentException("malformed crypto MKI");
            }
            return new Mki(new BigInteger(value), Integer.parseInt(length));
        }
    }
}
