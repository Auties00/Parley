package com.github.auties00.parley.peer;

import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.concurrent.ThreadFactory;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

/// The [PeerSctpTransport] of a connection, reading the backend's current association, which a restart replaces.
///
/// While no association is in place, the view reports an association with the default maximum message size, no
/// channel limit and zero counts, [SctpTransportState#CONNECTING] while an applied offer proposes the data section
/// and [SctpTransportState#CLOSED] otherwise, as when the connection closed.
final class PeerSctpTransportView implements PeerSctpTransport {
    /// The current association, empty while none is in place.
    private final Supplier<Optional<SctpTransport>> association;
    /// Whether the association is connecting while none is in place: an applied offer proposes the data section.
    private final BooleanSupplier proposed;
    /// The DTLS transport the association runs over.
    private final PeerDtlsTransport transport;
    /// The state changes of every association of the connection, in order.
    private final EventSource<SctpTransportState> events;
    /// The factory of the listeners' threads, the connection's.
    private final ThreadFactory threadFactory;

    /// Creates the view of the association `association` supplies, over `transport`, whose state changes `events`
    /// carries and whose listeners run on threads of `threadFactory`; `proposed` tells whether a missing
    /// association is connecting.
    PeerSctpTransportView(Supplier<Optional<SctpTransport>> association, BooleanSupplier proposed,
                          PeerDtlsTransport transport, EventSource<SctpTransportState> events,
                          ThreadFactory threadFactory) {
        this.association = Objects.requireNonNull(association);
        this.proposed = Objects.requireNonNull(proposed);
        this.transport = Objects.requireNonNull(transport);
        this.events = Objects.requireNonNull(events);
        this.threadFactory = Objects.requireNonNull(threadFactory);
    }

    @Override
    public EventStream<SctpTransportState> events() {
        return events.open();
    }

    @Override
    public Subscription addListener(Consumer<? super SctpTransportState> listener) {
        return events.addListener(listener, threadFactory);
    }

    @Override
    public PeerDtlsTransport transport() {
        return transport;
    }

    @Override
    public SctpTransportState state() {
        return association.get().map(SctpTransport::state).orElseGet(() -> proposed.getAsBoolean()
                ? SctpTransportState.CONNECTING : SctpTransportState.CLOSED);
    }

    @Override
    public long maxMessageSize() {
        return association.get().map(SctpTransport::maxMessageSize).orElse(SctpTransport.DEFAULT_REMOTE_MAX_MESSAGE_SIZE);
    }

    @Override
    public OptionalInt maxChannels() {
        return association.get().map(SctpTransport::maxChannels).orElse(OptionalInt.empty());
    }

    @Override
    public long refusedMessages() {
        return association.get().map(SctpTransport::refusedMessages).orElse(0L);
    }

    @Override
    public long associationErrors() {
        return association.get().map(SctpTransport::associationErrors).orElse(0L);
    }

    @Override
    public long unclaimedMessagesDropped() {
        return association.get().map(SctpTransport::unclaimedMessagesDropped).orElse(0L);
    }

    /// {@return the state of the association}
    @Override
    public String toString() {
        return "PeerSctpTransport[state=" + state() + "]";
    }
}
