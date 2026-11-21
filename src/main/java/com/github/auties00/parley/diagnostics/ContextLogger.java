package com.github.auties00.parley.diagnostics;

import java.util.Objects;
import java.util.ResourceBundle;

/// A [System.Logger] that prefixes every message with the [LogContext] current on the logging thread, delegating to
/// the logger the platform's `System.LoggerFinder` returns for the same name.
///
/// The logger SPI is untouched: the application configures the same logger names and backends as before, and a
/// message logged outside any context passes through unchanged. A message at a level the delegate does not log is
/// dropped before the context is looked up, so a disabled level costs one [System.Logger#isLoggable] call, as it
/// does without the wrapper.
///
/// A message localized through a resource bundle is a key into it, so it is passed through without the prefix.
///
/// The prefix never contains an apostrophe or a brace, so a message with parameters keeps its
/// `java.text.MessageFormat` semantics. The wrapper is a `System.Logger` itself, which the platform's caller
/// inference skips, so the source class and method a backend records are those of the Parley class that logged.
public final class ContextLogger implements System.Logger {
    /// The logger the messages are delegated to.
    private final System.Logger delegate;

    private ContextLogger(System.Logger delegate) {
        this.delegate = delegate;
    }

    /// {@return the logger of `type`, named after its fully qualified name}
    ///
    /// @param type the class that logs
    public static System.Logger of(Class<?> type) {
        return new ContextLogger(System.getLogger(type.getName()));
    }

    /// {@return a logger that prefixes the messages it passes to `delegate`}
    ///
    /// @param delegate the logger the messages go to
    public static System.Logger wrap(System.Logger delegate) {
        return new ContextLogger(Objects.requireNonNull(delegate, "delegate cannot be null"));
    }

    @Override
    public String getName() {
        return delegate.getName();
    }

    @Override
    public boolean isLoggable(Level level) {
        return delegate.isLoggable(level);
    }

    @Override
    public void log(Level level, ResourceBundle bundle, String message, Throwable thrown) {
        if (!delegate.isLoggable(level)) {
            return;
        }
        delegate.log(level, bundle, bundle == null ? contextualize(message) : message, thrown);
    }

    @Override
    public void log(Level level, ResourceBundle bundle, String format, Object... params) {
        if (!delegate.isLoggable(level)) {
            return;
        }
        delegate.log(level, bundle, bundle == null ? contextualize(format) : format, params);
    }

    /// {@return `message` behind the current context's prefix}
    private static String contextualize(String message) {
        var prefix = LogContext.current().prefix();
        if (prefix.isEmpty()) {
            return message;
        }
        return message == null ? prefix.strip() : prefix + message;
    }
}
