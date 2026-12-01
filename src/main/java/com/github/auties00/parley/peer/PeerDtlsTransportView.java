package com.github.auties00.parley.peer;

import com.github.auties00.parley.dtls.DtlsException;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;

import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;
import java.util.function.Consumer;

/// The [PeerDtlsTransport] of one transport, reading its [DtlsTransport] and fed its state changes by the backend.
final class PeerDtlsTransportView implements PeerDtlsTransport {
    /// The transport the view reads; replaced when the peer restarts DTLS.
    private volatile DtlsTransport dtls;
    /// The view of the ICE transport under it.
    private final PeerIceTransportView ice;
    /// The state changes the backend publishes.
    private final EventSource<DtlsState> events = new EventSource<>();
    /// The factory of the listeners' threads, the connection's.
    private final ThreadFactory threadFactory;
    /// Guards [#closedLast], so the final `CLOSED` is raised once.
    private final Object lock = new Object();
    /// Whether the last change raised was to `CLOSED`; guarded by [#lock].
    private boolean closedLast;

    /// Creates the view of `dtls` over `ice`, whose listeners run on threads of `threadFactory`.
    PeerDtlsTransportView(DtlsTransport dtls, PeerIceTransportView ice, ThreadFactory threadFactory) {
        this.dtls = Objects.requireNonNull(dtls);
        this.ice = Objects.requireNonNull(ice);
        this.threadFactory = Objects.requireNonNull(threadFactory);
    }

    @Override
    public PeerIceTransport iceTransport() {
        return ice;
    }

    @Override
    public DtlsState state() {
        return dtls.state();
    }

    @Override
    public Optional<DtlsException> failure() {
        return dtls.failure();
    }

    @Override
    public List<X509Certificate> remoteCertificates() {
        return dtls.remoteCertificates();
    }

    @Override
    public EventStream<DtlsState> events() {
        return events.open();
    }

    @Override
    public Subscription addListener(Consumer<? super DtlsState> listener) {
        return events.addListener(listener, threadFactory);
    }

    /// Reads `replacement` from now on, as when a DTLS restart replaces the association.
    void replace(DtlsTransport replacement) {
        this.dtls = Objects.requireNonNull(replacement);
    }

    /// Raises a state change.
    void publish(DtlsState state) {
        synchronized (lock) {
            closedLast = state == DtlsState.CLOSED;
            events.publish(state);
        }
    }

    /// Ends the event streams of this view and of its ICE view, as when the transport closes, each after a change
    /// to `CLOSED` unless one was raised.
    void end() {
        synchronized (lock) {
            if (!closedLast) {
                closedLast = true;
                events.publish(DtlsState.CLOSED);
            }
            events.end();
        }
        ice.end();
    }

    /// {@return the state of the transport}
    @Override
    public String toString() {
        return "PeerDtlsTransport[state=" + state() + "]";
    }
}
