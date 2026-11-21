package com.github.auties00.parley.diagnostics;

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicLong;

/// The diagnostic context of the work a thread runs: the peer connection, transport, component, media section and
/// synchronization source it serves.
///
/// The context of the current thread is a [ScopedValue], [#current()]. Every component captures it, narrowed to its
/// own name, when it is created, and binds that context on every thread it starts and around the callbacks it runs,
/// so a component created inside a peer connection's scope carries the connection's identity into every thread
/// below it without being told. [ContextLogger] prefixes each message with the current context, and the JFR events
/// of [Diagnostics] carry the context of the component that raised them.
///
/// A context is immutable; the `with` methods return a narrowed copy. Its rendered prefix is computed once, when it
/// is created, so logging under a context costs a scoped-value lookup and nothing more.
public final class LogContext {
    /// The context of a thread that runs outside any Parley scope.
    public static final LogContext EMPTY = new LogContext(null, null, null, null, -1);

    /// The context bound to the current thread.
    private static final ScopedValue<LogContext> CURRENT = ScopedValue.newInstance();

    /// The source of connection identifiers.
    private static final AtomicLong CONNECTIONS = new AtomicLong();

    /// The peer connection, or `null`.
    private final String connection;
    /// The transport within the connection, or `null`.
    private final String transport;
    /// The component, or `null`.
    private final String component;
    /// The media section, or `null`.
    private final String mid;
    /// The synchronization source, or `-1`.
    private final long ssrc;
    /// The prefix [ContextLogger] puts before a message, empty for [#EMPTY].
    private final String prefix;

    private LogContext(String connection, String transport, String component, String mid, long ssrc) {
        this.connection = connection;
        this.transport = transport;
        this.component = component;
        this.mid = mid;
        this.ssrc = ssrc;
        this.prefix = render();
    }

    /// {@return the context bound to the current thread, or [#EMPTY] when none is}
    public static LogContext current() {
        return CURRENT.orElse(EMPTY);
    }

    /// {@return a new, process-unique peer connection identifier: `pc-1` for the first}
    public static String nextConnectionId() {
        return "pc-" + CONNECTIONS.incrementAndGet();
    }

    /// {@return a context naming the peer connection `connection` alone}
    ///
    /// The transport, component, media section and synchronization source of this context belong to another
    /// connection, so they are not kept.
    ///
    /// @param connection the connection identifier
    public LogContext withConnection(String connection) {
        return new LogContext(Objects.requireNonNull(connection, "connection cannot be null"), null, null, null, -1);
    }

    /// {@return a copy of this context naming the transport `transport`, with no component, section or source}
    ///
    /// @param transport the transport identifier
    public LogContext withTransport(String transport) {
        return new LogContext(connection, Objects.requireNonNull(transport, "transport cannot be null"), null, null,
                -1);
    }

    /// {@return a copy of this context naming the component `component`}
    ///
    /// @param component the component, a short lowercase name
    public LogContext withComponent(String component) {
        Objects.requireNonNull(component, "component cannot be null");
        return component.equals(this.component) ? this : new LogContext(connection, transport, component, mid, ssrc);
    }

    /// {@return a copy of this context naming the media section `mid`}
    ///
    /// @param mid the media identification
    public LogContext withMid(String mid) {
        return new LogContext(connection, transport, component, Objects.requireNonNull(mid, "mid cannot be null"),
                ssrc);
    }

    /// {@return a copy of this context naming the synchronization source `ssrc`}
    ///
    /// @param ssrc the synchronization source; its low 32 bits are kept
    public LogContext withSsrc(long ssrc) {
        return new LogContext(connection, transport, component, mid, ssrc & 0xFFFFFFFFL);
    }

    /// {@return the peer connection: `pc-1` and so on}
    public Optional<String> connection() {
        return Optional.ofNullable(connection);
    }

    /// {@return the transport within the connection, the identifier its statistics use}
    public Optional<String> transport() {
        return Optional.ofNullable(transport);
    }

    /// {@return the component: `ice`, `dtls`, `rtp`, `sctp`, `turn` and so on}
    public Optional<String> component() {
        return Optional.ofNullable(component);
    }

    /// {@return the media section}
    public Optional<String> mid() {
        return Optional.ofNullable(mid);
    }

    /// {@return the synchronization source}
    public OptionalLong ssrc() {
        return ssrc < 0 ? OptionalLong.empty() : OptionalLong.of(ssrc);
    }

    /// {@return the prefix of a message logged under this context: the bracketed context and a space, or an empty
    /// string for a context that names nothing}
    ///
    /// The prefix holds no apostrophe or brace, so it can precede a `java.text.MessageFormat` pattern unchanged.
    public String prefix() {
        return prefix;
    }

    /// Runs `operation` with this context bound to the current thread.
    ///
    /// @param operation the operation
    public void run(Runnable operation) {
        ScopedValue.where(CURRENT, this).run(operation);
    }

    /// Calls `operation` with this context bound to the current thread.
    ///
    /// @param operation the operation
    /// @param <T>       the type of the result
    /// @param <X>       the type of the exception `operation` throws
    /// @return what `operation` returns
    /// @throws X what `operation` throws
    public <T, X extends Throwable> T call(ScopedValue.CallableOp<? extends T, X> operation) throws X {
        return ScopedValue.where(CURRENT, this).call(operation);
    }

    /// {@return `operation` wrapped to run with this context bound}
    ///
    /// @param operation the operation, typically the body of a thread
    public Runnable bind(Runnable operation) {
        Objects.requireNonNull(operation, "operation cannot be null");
        return () -> ScopedValue.where(CURRENT, this).run(operation);
    }

    /// {@return `operation` wrapped to run with the context current when this method is called, or `operation`
    /// itself when no context is}
    ///
    /// @param operation the operation, typically the body of a thread
    public static Runnable inherit(Runnable operation) {
        var captured = current();
        return captured == EMPTY ? Objects.requireNonNull(operation, "operation cannot be null")
                : captured.bind(operation);
    }

    /// Creates a thread of `factory` that runs `operation` with this context bound, without starting it.
    ///
    /// @param factory   the factory
    /// @param operation the body of the thread
    /// @return the thread
    /// @throws IllegalStateException if the factory refused to create a thread
    public Thread newThread(ThreadFactory factory, Runnable operation) {
        var thread = factory.newThread(bind(operation));
        if (thread == null) {
            throw new IllegalStateException("the thread factory refused to create a thread");
        }
        return thread;
    }

    /// Starts a thread of `factory` that runs `operation` with this context bound.
    ///
    /// @param factory   the factory
    /// @param operation the body of the thread
    /// @return the started thread
    /// @throws IllegalStateException if the factory refused to create a thread
    public Thread start(ThreadFactory factory, Runnable operation) {
        var thread = newThread(factory, operation);
        thread.start();
        return thread;
    }

    /// {@return the bracketed rendering of the context followed by a space, or an empty string}
    private String render() {
        var builder = new StringBuilder();
        append(builder, null, connection);
        append(builder, "transport=", transport);
        append(builder, null, component);
        append(builder, "mid=", mid);
        if (ssrc >= 0) {
            append(builder, "ssrc=", Long.toString(ssrc));
        }
        return builder.isEmpty() ? "" : "[" + builder + "] ";
    }

    /// Appends one part of the rendering, its characters outside printable ASCII, and the apostrophes and braces a
    /// message pattern would interpret, replaced by `_`.
    private static void append(StringBuilder builder, String label, String value) {
        if (value == null) {
            return;
        }
        if (!builder.isEmpty()) {
            builder.append(' ');
        }
        if (label != null) {
            builder.append(label);
        }
        for (var index = 0; index < value.length(); index++) {
            var character = value.charAt(index);
            var plain = character > 0x20 && character < 0x7F && character != '\'' && character != '{'
                    && character != '}' && character != '[' && character != ']';
            builder.append(plain ? character : '_');
        }
    }

    @Override
    public String toString() {
        return prefix.isEmpty() ? "[]" : prefix.strip();
    }
}
