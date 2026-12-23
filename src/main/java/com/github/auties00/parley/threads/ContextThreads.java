package com.github.auties00.parley.threads;

import com.github.auties00.parley.diagnostics.LogContext;

import java.util.Objects;
import java.util.concurrent.ThreadFactory;

/// Creates and starts threads that run with a [LogContext] bound, so every thread a component starts carries the
/// context of the component.
public final class ContextThreads {
    private ContextThreads() {
    }

    /// {@return `operation` wrapped to run with the context current when this method is called, or `operation`
    /// itself when no context is}
    ///
    /// @param operation the operation, typically the body of a thread
    public static Runnable inherit(Runnable operation) {
        Objects.requireNonNull(operation, "operation cannot be null");
        var captured = LogContext.current();
        return captured == LogContext.EMPTY ? operation : captured.bind(operation);
    }

    /// Creates a thread of `factory` that runs `operation` with `context` bound, without starting it.
    ///
    /// @param context   the context
    /// @param factory   the factory
    /// @param operation the body of the thread
    /// @return the thread
    /// @throws IllegalStateException if the factory refused to create a thread
    public static Thread newThread(LogContext context, ThreadFactory factory, Runnable operation) {
        var thread = factory.newThread(context.bind(operation));
        if (thread == null) {
            throw new IllegalStateException("the thread factory refused to create a thread");
        }
        return thread;
    }

    /// Starts a thread of `factory` that runs `operation` with `context` bound.
    ///
    /// @param context   the context
    /// @param factory   the factory
    /// @param operation the body of the thread
    /// @return the started thread
    /// @throws IllegalStateException if the factory refused to create a thread
    public static Thread start(LogContext context, ThreadFactory factory, Runnable operation) {
        var thread = newThread(context, factory, operation);
        thread.start();
        return thread;
    }
}
