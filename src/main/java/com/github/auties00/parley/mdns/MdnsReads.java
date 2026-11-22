package com.github.auties00.parley.mdns;

import com.github.auties00.parley.diagnostics.ContextLogger;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.time.Duration;

/// The pacing of one reading thread's failed receives: a failure on a socket that is still meant to be open (it
/// could not rebind after an interrupt closed its channel, or the reader was interrupted) is retried after a pause
/// that doubles from [#RETRY_MIN] to [#RETRY_MAX], and after [#MAX_FAILURES] in a row the socket is given up.
///
/// Not thread-safe: each reading thread keeps its own.
final class MdnsReads {
    private static final System.Logger LOGGER = ContextLogger.of(MdnsReads.class);

    /// The first pause before a failed receive is retried.
    static final Duration RETRY_MIN = Duration.ofMillis(50);

    /// The longest pause before a failed receive is retried.
    static final Duration RETRY_MAX = Duration.ofSeconds(1);

    /// The failed receives in a row after which a socket is given up, about four seconds of retries.
    static final int MAX_FAILURES = 8;

    /// The pause before the next retry.
    private Duration backoff = RETRY_MIN;

    /// The failed receives since the last one that succeeded.
    private int failures;

    /// Records a receive that succeeded, which resets the pacing.
    void succeeded() {
        failures = 0;
        backoff = RETRY_MIN;
    }

    /// Records a failed receive and, unless the socket is to be given up, pauses before the retry.
    ///
    /// An interrupt from outside the reader counts as one more failure and never stops the pause early.
    ///
    /// @param failure the failure
    /// @param owner   what reads the socket, for the log
    /// @return whether to retry the receive; `false` once the socket is given up, which is logged as a warning
    boolean retry(IOException failure, String owner) {
        if (++failures >= MAX_FAILURES) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the mDNS " + owner + " cannot read its socket; giving it up", failure);
            }
            return false;
        }
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "the mDNS " + owner + " cannot read its socket; retrying", failure);
        }
        Thread.interrupted();
        try {
            Thread.sleep(backoff);
        } catch (InterruptedException interrupted) {
            Thread.interrupted();
        }
        backoff = backoff.multipliedBy(2).compareTo(RETRY_MAX) > 0 ? RETRY_MAX : backoff.multipliedBy(2);
        return true;
    }
}
