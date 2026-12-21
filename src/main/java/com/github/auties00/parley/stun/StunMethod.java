package com.github.auties00.parley.stun;

/// A STUN method: the 12-bit number in a message's type, whatever protocol defines it.
///
/// The methods of RFC 8489 and RFC 8656 are constants; any other number is a method too, so a message of a method
/// Parley does not know decodes, and the component that consumes it decides whether to handle it: an ICE agent
/// answers only [#BINDING], a TURN client takes only the responses of its own requests. What a number means is a
/// property of the [StunDialect] the message is read with, not of the number: a tunnelled control protocol may reuse
/// `0x003` for something other than an Allocate.
///
/// Two methods compare equal by number. [#of(int)] returns the constants for the RFC numbers and one cached method
/// for every other number, so resolving a method allocates nothing once its number has been seen.
///
/// @param code the 12-bit method number, `0x000..0xFFF`
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
public record StunMethod(int code) {
    /// The largest method number, twelve bits.
    public static final int MAX_CODE = 0xFFF;

    /// Binding, which reports the reflexive transport address and carries ICE connectivity checks.
    public static final StunMethod BINDING = new StunMethod(0x001);

    /// TURN Allocate, which reserves a relayed transport address.
    public static final StunMethod ALLOCATE = new StunMethod(0x003);

    /// TURN Refresh, which extends or deletes an allocation.
    public static final StunMethod REFRESH = new StunMethod(0x004);

    /// TURN Send, the indication that relays data to a peer.
    public static final StunMethod SEND = new StunMethod(0x006);

    /// TURN Data, the indication that carries data relayed from a peer.
    public static final StunMethod DATA = new StunMethod(0x007);

    /// TURN CreatePermission, which lets a peer's IP address send to the relayed address.
    public static final StunMethod CREATE_PERMISSION = new StunMethod(0x008);

    /// TURN ChannelBind, which binds a channel number to a peer.
    public static final StunMethod CHANNEL_BIND = new StunMethod(0x009);

    /// The methods [#of(int)] made for the numbers no RFC defines, by number, filled on first use; a slot read as
    /// `null` by two threads at once may be filled twice with equal methods, which is harmless since the record's
    /// field is final.
    private static final StunMethod[] CACHE = new StunMethod[MAX_CODE + 1];

    /// Creates a method.
    ///
    /// @param code the 12-bit method number
    /// @throws IllegalArgumentException if `code` is outside `0x000..0xFFF`
    public StunMethod {
        if (code < 0 || code > MAX_CODE) {
            throw new IllegalArgumentException("STUN method out of range: 0x" + Integer.toHexString(code));
        }
    }

    /// {@return the method numbered `code`: the constant for an RFC 8489 or RFC 8656 number, a cached method
    /// otherwise}
    ///
    /// @param code the 12-bit method number
    /// @throws IllegalArgumentException if `code` is outside `0x000..0xFFF`
    public static StunMethod of(int code) {
        var standard = standard(code);
        if (standard != null) {
            return standard;
        }
        if (code < 0 || code > MAX_CODE) {
            throw new IllegalArgumentException("STUN method out of range: 0x" + Integer.toHexString(code));
        }
        var cached = CACHE[code];
        if (cached == null) {
            cached = new StunMethod(code);
            CACHE[code] = cached;
        }
        return cached;
    }

    /// {@return the constant numbered `code`, or `null` when no RFC defines it}
    static StunMethod standard(int code) {
        return switch (code) {
            case 0x001 -> BINDING;
            case 0x003 -> ALLOCATE;
            case 0x004 -> REFRESH;
            case 0x006 -> SEND;
            case 0x007 -> DATA;
            case 0x008 -> CREATE_PERMISSION;
            case 0x009 -> CHANNEL_BIND;
            default -> null;
        };
    }

    /// {@return the RFC name of the method numbered `code`, or `null` when no RFC defines it}
    static String standardName(int code) {
        return switch (code) {
            case 0x001 -> "BINDING";
            case 0x003 -> "ALLOCATE";
            case 0x004 -> "REFRESH";
            case 0x006 -> "SEND";
            case 0x007 -> "DATA";
            case 0x008 -> "CREATE_PERMISSION";
            case 0x009 -> "CHANNEL_BIND";
            default -> null;
        };
    }

    /// {@return the RFC 8489 or RFC 8656 name of the method, such as `BINDING`, or its number in hexadecimal, such
    /// as `0x201`, for any other}
    ///
    /// A [StunDialect] names the methods it defines through [StunDialect#methodName(StunMethod)].
    @Override
    public String toString() {
        var name = standardName(code);
        return name != null ? name : "0x" + Integer.toHexString(code);
    }
}
