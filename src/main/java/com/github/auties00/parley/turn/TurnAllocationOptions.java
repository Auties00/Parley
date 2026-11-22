package com.github.auties00.parley.turn;

import com.github.auties00.parley.stun.StunAddressFamily;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;

/// What an Allocate request asks the TURN server for, and where the allocation delivers relayed data.
///
/// Giving the receiver here means no datagram a peer relays can arrive before it is installed.
///
/// {@snippet lang = java :
/// var options = TurnAllocationOptions.IPV4
///         .withReceiver((peer, data, arrival) -> handle(peer, data))
///         .withLifetime(Duration.ofMinutes(20))
///         .withEvenPort(true);
/// var allocation = client.allocate(options, Duration.ofSeconds(5));
/// }
///
/// @param family           the family of the relayed address; [StunAddressFamily#IPV6] adds `REQUESTED-ADDRESS-FAMILY`,
///                         except with a `reservationToken`, whose reserved address already has the family of the
///                         allocation that reserved it (RFC 8656 section 7.1)
/// @param dualStack        whether to ask for an IPv6 relayed address too, with `ADDITIONAL-ADDRESS-FAMILY`, so one
///                         allocation relays to peers of both families; only with [StunAddressFamily#IPV4], and
///                         never with `reserveNextPort` or a `reservationToken` (RFC 8656 section 7.1). A server
///                         that cannot add the second family still grants the first and reports why in
///                         [TurnAllocation#addressError()]; one that does not know the attribute grants the first
///                         family only
/// @param lifetime         the lifetime to ask for, or an empty optional for the server's default (600 seconds);
///                         `LIFETIME` carries whole seconds, so a lifetime below one second is raised to one second,
///                         since a zero `LIFETIME` in a Refresh deletes the allocation
/// @param dontFragment     whether to send `DONT-FRAGMENT`, asking the server to set the DF bit towards peers; a
///                         server that does not understand it is asked again without it, and Send indications carry
///                         it only when the allocation accepted it
/// @param evenPort         whether to send `EVEN-PORT`, asking for an even relayed port (RTP's, by RFC 3550
///                         convention)
/// @param reserveNextPort  whether `EVEN-PORT` also asks the server to reserve the next higher port, whose
///                         `RESERVATION-TOKEN` the allocation then reports; only with `evenPort`
/// @param reservationToken the token of a port reserved by an earlier allocation's `EVEN-PORT`, sent as
///                         `RESERVATION-TOKEN` to allocate that port; exclusive with `evenPort`
/// @param receiver         the receiver of datagrams relayed from peers, called on the client's reading thread;
///                         without one, relayed datagrams are dropped
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
public record TurnAllocationOptions(StunAddressFamily family, boolean dualStack, Optional<Duration> lifetime,
                                    boolean dontFragment, boolean evenPort, boolean reserveNextPort,
                                    Optional<TurnReservationToken> reservationToken,
                                    Optional<TurnDataReceiver> receiver) {
    /// An IPv4 relay with the server's default lifetime, no `DONT-FRAGMENT` and no receiver.
    public static final TurnAllocationOptions IPV4 = new TurnAllocationOptions(StunAddressFamily.IPV4, false,
            Optional.empty(), false, false, false, Optional.empty(), Optional.empty());

    /// An IPv6 relay with the server's default lifetime, no `DONT-FRAGMENT` and no receiver.
    public static final TurnAllocationOptions IPV6 = new TurnAllocationOptions(StunAddressFamily.IPV6, false,
            Optional.empty(), false, false, false, Optional.empty(), Optional.empty());

    /// An IPv4 and an IPv6 relay from one allocation, with the server's default lifetime, no `DONT-FRAGMENT` and no
    /// receiver.
    public static final TurnAllocationOptions DUAL_STACK = new TurnAllocationOptions(StunAddressFamily.IPV4, true,
            Optional.empty(), false, false, false, Optional.empty(), Optional.empty());

    /// Creates options.
    ///
    /// @throws IllegalArgumentException if `lifetime` is not positive or longer than `2^32 - 1` seconds,
    ///                                  `reserveNextPort` is set without `evenPort`,
    ///                                  both `evenPort` and `reservationToken` are given, or `dualStack` is set with
    ///                                  an IPv6 `family`, `reserveNextPort` or a `reservationToken` (RFC 8656
    ///                                  sections 7.1 and 7.2)
    public TurnAllocationOptions {
        Objects.requireNonNull(family, "family cannot be null");
        Objects.requireNonNull(lifetime, "lifetime cannot be null");
        Objects.requireNonNull(reservationToken, "reservationToken cannot be null");
        Objects.requireNonNull(receiver, "receiver cannot be null");
        if (lifetime.isPresent()) {
            var value = lifetime.get();
            if (value.isNegative() || value.isZero()) {
                throw new IllegalArgumentException("lifetime must be positive");
            }
            if (value.getSeconds() > 0xFFFFFFFFL) {
                throw new IllegalArgumentException("lifetime longer than 2^32 - 1 seconds: " + value);
            }
            if (value.getSeconds() == 0) {
                lifetime = Optional.of(Duration.ofSeconds(1));
            }
        }
        if (reserveNextPort && !evenPort) {
            throw new IllegalArgumentException("reserveNextPort needs evenPort");
        }
        if (evenPort && reservationToken.isPresent()) {
            throw new IllegalArgumentException("EVEN-PORT and RESERVATION-TOKEN cannot be combined");
        }
        if (dualStack && family != StunAddressFamily.IPV4) {
            throw new IllegalArgumentException("a dual-stack allocation asks for IPv4 first");
        }
        if (dualStack && (reserveNextPort || reservationToken.isPresent())) {
            throw new IllegalArgumentException("ADDITIONAL-ADDRESS-FAMILY cannot be combined with a port reservation");
        }
    }

    /// {@return a copy of these options with `DONT-FRAGMENT` set as given}
    ///
    /// @param dontFragment whether to send `DONT-FRAGMENT`
    public TurnAllocationOptions withDontFragment(boolean dontFragment) {
        return new TurnAllocationOptions(family, dualStack, lifetime, dontFragment, evenPort, reserveNextPort,
                reservationToken, receiver);
    }

    /// {@return a copy of these options asking for an IPv6 relayed address next to the IPv4 one, or not; the family
    /// becomes [StunAddressFamily#IPV4] and any port reservation is dropped when `dualStack` is set}
    ///
    /// @param dualStack whether to send `ADDITIONAL-ADDRESS-FAMILY` for IPv6
    public TurnAllocationOptions withDualStack(boolean dualStack) {
        return dualStack
                ? new TurnAllocationOptions(StunAddressFamily.IPV4, true, lifetime, dontFragment, evenPort, false,
                Optional.empty(), receiver)
                : new TurnAllocationOptions(family, false, lifetime, dontFragment, evenPort, reserveNextPort,
                reservationToken, receiver);
    }

    /// {@return a copy of these options in the given family; the dual-stack request is dropped for
    /// [StunAddressFamily#IPV6], which it cannot be combined with}
    ///
    /// @param family the family of the relayed address
    public TurnAllocationOptions withFamily(StunAddressFamily family) {
        Objects.requireNonNull(family, "family cannot be null");
        return new TurnAllocationOptions(family, dualStack && family == StunAddressFamily.IPV4, lifetime, dontFragment,
                evenPort, reserveNextPort, reservationToken, receiver);
    }

    /// {@return a copy of these options asking for `lifetime`}
    ///
    /// @param lifetime the lifetime to ask for; below one second, one second
    /// @throws IllegalArgumentException if `lifetime` is not positive or longer than `2^32 - 1` seconds
    public TurnAllocationOptions withLifetime(Duration lifetime) {
        Objects.requireNonNull(lifetime, "lifetime cannot be null");
        return new TurnAllocationOptions(family, dualStack, Optional.of(lifetime), dontFragment, evenPort,
                reserveNextPort, reservationToken, receiver);
    }

    /// {@return a copy of these options leaving the lifetime to the server's default}
    public TurnAllocationOptions withoutLifetime() {
        return new TurnAllocationOptions(family, dualStack, Optional.empty(), dontFragment, evenPort, reserveNextPort,
                reservationToken, receiver);
    }

    /// {@return a copy of these options sending `EVEN-PORT`, or not, as given}
    ///
    /// Setting it drops any reservation token, which cannot be combined with it; clearing it also stops reserving
    /// the next port.
    ///
    /// @param evenPort whether to ask for an even relayed port
    /// @see #withReserveNextPort(boolean)
    public TurnAllocationOptions withEvenPort(boolean evenPort) {
        return evenPort
                ? new TurnAllocationOptions(family, dualStack, lifetime, dontFragment, true, reserveNextPort,
                Optional.empty(), receiver)
                : new TurnAllocationOptions(family, dualStack, lifetime, dontFragment, false, false,
                reservationToken, receiver);
    }

    /// {@return a copy of these options reserving the port after the even relayed port, or not, as given}
    ///
    /// Setting it also sets `EVEN-PORT`, which carries the request, and drops any reservation token and the
    /// dual-stack request, which cannot be combined with it; clearing it keeps `EVEN-PORT` as it is.
    ///
    /// @param reserveNextPort whether the server reserves the next higher port and reports its token
    public TurnAllocationOptions withReserveNextPort(boolean reserveNextPort) {
        return reserveNextPort
                ? new TurnAllocationOptions(family, false, lifetime, dontFragment, true, true, Optional.empty(),
                receiver)
                : new TurnAllocationOptions(family, dualStack, lifetime, dontFragment, evenPort, false,
                reservationToken, receiver);
    }

    /// {@return a copy of these options allocating the port an earlier allocation reserved; `EVEN-PORT` and the
    /// dual-stack request are dropped}
    ///
    /// @param token the token the earlier allocation reported in [TurnAllocation#reservationToken()]
    public TurnAllocationOptions withReservationToken(TurnReservationToken token) {
        return new TurnAllocationOptions(family, false, lifetime, dontFragment, false, false,
                Optional.of(Objects.requireNonNull(token, "token cannot be null")), receiver);
    }

    /// {@return a copy of these options without a reservation token}
    public TurnAllocationOptions withoutReservationToken() {
        return new TurnAllocationOptions(family, dualStack, lifetime, dontFragment, evenPort, reserveNextPort,
                Optional.empty(), receiver);
    }

    /// {@return a copy of these options delivering relayed datagrams to `receiver`}
    ///
    /// @param receiver the receiver, called on the client's reading thread
    public TurnAllocationOptions withReceiver(TurnDataReceiver receiver) {
        return new TurnAllocationOptions(family, dualStack, lifetime, dontFragment, evenPort, reserveNextPort,
                reservationToken, Optional.of(Objects.requireNonNull(receiver, "receiver cannot be null")));
    }

    /// {@return a copy of these options without a receiver, so relayed datagrams are dropped}
    public TurnAllocationOptions withoutReceiver() {
        return new TurnAllocationOptions(family, dualStack, lifetime, dontFragment, evenPort, reserveNextPort,
                reservationToken, Optional.empty());
    }
}
