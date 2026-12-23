package com.github.auties00.parley.diagnostics;

import com.github.auties00.parley.threads.ContextThreads;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.ListResourceBundle;
import java.util.ResourceBundle;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The logging context: its rendering, its binding on the threads Parley starts, and the logger that prints it.
@DisplayName("logging context")
class LogContextTest {
    /// A logger that keeps what it is asked to log, at levels from `minimum` up.
    static final class RecordingLogger implements System.Logger {
        final List<String> messages = new ArrayList<>();
        final List<Object[]> parameters = new ArrayList<>();
        final Level minimum;

        RecordingLogger(Level minimum) {
            this.minimum = minimum;
        }

        @Override
        public String getName() {
            return "recording";
        }

        @Override
        public boolean isLoggable(Level level) {
            return level.getSeverity() >= minimum.getSeverity();
        }

        @Override
        public void log(Level level, ResourceBundle bundle, String message, Throwable thrown) {
            messages.add(message);
            parameters.add(null);
        }

        @Override
        public void log(Level level, ResourceBundle bundle, String format, Object... params) {
            messages.add(format);
            parameters.add(params);
        }
    }

    @Nested
    @DisplayName("context")
    class Context {
        @Test
        @DisplayName("renders the connection, transport, component, section and source in that order")
        void rendering() {
            var context = LogContext.EMPTY.withConnection("pc-7").withTransport("0").withComponent("rtp")
                    .withMid("audio").withSsrc(0x1_0000_0005L);
            assertEquals("[pc-7 transport=0 rtp mid=audio ssrc=5] ", context.prefix());
            assertEquals(5, context.ssrc().orElseThrow());
            assertEquals("", LogContext.EMPTY.prefix());
            assertEquals("[]", LogContext.EMPTY.toString());
        }

        @Test
        @DisplayName("clears what belongs to another connection or transport")
        void narrowing() {
            var media = LogContext.EMPTY.withConnection("pc-1").withTransport("0").withComponent("ice").withMid("v");
            assertEquals("[pc-2] ", media.withConnection("pc-2").prefix());
            assertEquals("[pc-1 transport=1] ", media.withTransport("1").prefix());
            assertSame(media, media.withComponent("ice"));
        }

        @Test
        @DisplayName("replaces the characters a message pattern or a log line would misread")
        void sanitized() {
            var context = LogContext.EMPTY.withConnection("pc-1").withMid("a'{b} c]\n");
            assertEquals("[pc-1 mid=a__b__c__] ", context.prefix());
        }

        @Test
        @DisplayName("is bound for the operation it runs, and inherited by threads started inside it")
        void binding() throws Exception {
            var context = LogContext.EMPTY.withConnection("pc-1").withComponent("ice");
            assertSame(LogContext.EMPTY, LogContext.current());
            var inherited = new AtomicReference<LogContext>();
            var bound = new AtomicReference<LogContext>();
            context.run(() -> {
                var thread = Thread.ofVirtual()
                        .unstarted(ContextThreads.inherit(() -> inherited.set(LogContext.current())));
                thread.start();
                try {
                    thread.join();
                } catch (InterruptedException exception) {
                    throw new AssertionError(exception);
                }
            });
            ContextThreads.start(context, Thread.ofPlatform().factory(), () -> bound.set(LogContext.current())).join();
            assertSame(context, inherited.get());
            assertSame(context, bound.get());
            assertSame(LogContext.EMPTY, LogContext.current());
            assertEquals("pc-1", context.call(() -> LogContext.current().connection().orElseThrow()));
        }

        @Test
        @DisplayName("exposes only the context an application reads, narrows and binds, none of Parley's own plumbing")
        void publicSurface() {
            var methods = java.util.Arrays.stream(LogContext.class.getDeclaredMethods())
                    .filter(method -> java.lang.reflect.Modifier.isPublic(method.getModifiers()))
                    .map(java.lang.reflect.Method::getName)
                    .collect(java.util.stream.Collectors.toCollection(java.util.TreeSet::new));
            assertEquals(new java.util.TreeSet<>(java.util.List.of("bind", "call", "component", "connection", "current",
                    "mid", "run", "ssrc", "toString", "transport", "withComponent", "withConnection", "withMid",
                    "withSsrc", "withTransport")), methods);
            var fields = java.util.Arrays.stream(LogContext.class.getDeclaredFields())
                    .filter(field -> java.lang.reflect.Modifier.isPublic(field.getModifiers()))
                    .map(java.lang.reflect.Field::getName)
                    .toList();
            assertEquals(java.util.List.of("EMPTY"), fields);
        }
    }

    @Nested
    @DisplayName("logger")
    class ContextLoggerTest {
        @Test
        @DisplayName("prefixes messages with the current context and leaves others alone")
        void prefixes() {
            var delegate = new RecordingLogger(System.Logger.Level.DEBUG);
            var logger = ContextLogger.wrap(delegate);
            logger.log(System.Logger.Level.INFO, "outside");
            LogContext.EMPTY.withConnection("pc-3").withComponent("dtls").run(() -> {
                logger.log(System.Logger.Level.INFO, "inside {0}", "value");
                logger.log(System.Logger.Level.DEBUG, () -> "supplied");
            });
            assertEquals(List.of("outside", "[pc-3 dtls] inside {0}", "[pc-3 dtls] supplied"), delegate.messages);
            assertEquals("value", delegate.parameters.get(1)[0]);
        }

        @Test
        @DisplayName("builds nothing for a level the delegate does not log")
        void disabled() {
            var delegate = new RecordingLogger(System.Logger.Level.WARNING);
            var logger = ContextLogger.wrap(delegate);
            LogContext.EMPTY.withConnection("pc-4").run(() -> logger.log(System.Logger.Level.DEBUG, () -> {
                throw new AssertionError("the supplier ran");
            }));
            assertTrue(delegate.messages.isEmpty());
            assertFalse(logger.isLoggable(System.Logger.Level.DEBUG));
        }

        @Test
        @DisplayName("passes a resource bundle key through unchanged")
        void bundle() {
            var delegate = new RecordingLogger(System.Logger.Level.DEBUG);
            var logger = ContextLogger.wrap(delegate);
            var bundle = new ListResourceBundle() {
                @Override
                protected Object[][] getContents() {
                    return new Object[][]{{"key", "text"}};
                }
            };
            LogContext.EMPTY.withConnection("pc-5").run(() -> logger.log(System.Logger.Level.INFO, bundle, "key"));
            assertEquals(List.of("key"), delegate.messages);
        }

        @Test
        @DisplayName("formats through java.util.logging with the logging class as the source")
        void julBackend() {
            var name = "com.github.auties00.parley.diagnostics.LogContextTest";
            var julLogger = Logger.getLogger(name);
            var records = new ArrayList<LogRecord>();
            var sources = new ArrayList<String>();
            var handler = new Handler() {
                @Override
                public void publish(LogRecord record) {
                    sources.add(record.getSourceClassName());
                    records.add(record);
                }

                @Override
                public void flush() {
                }

                @Override
                public void close() {
                }
            };
            julLogger.addHandler(handler);
            julLogger.setLevel(Level.ALL);
            try {
                var logger = ContextLogger.of(LogContextTest.class);
                assertEquals(name, logger.getName());
                LogContext.EMPTY.withConnection("pc-6").withTransport("1").withComponent("ice")
                        .run(() -> logger.log(System.Logger.Level.DEBUG, "pair {0} selected", "x"));
                assertEquals(1, records.size());
                var record = records.getFirst();
                assertEquals("[pc-6 transport=1 ice] pair x selected",
                        new java.util.logging.SimpleFormatter().formatMessage(record));
                assertEquals(List.of(ContextLoggerTest.class.getName()), sources);
                assertNull(record.getThrown());
            } finally {
                julLogger.removeHandler(handler);
                julLogger.setLevel(null);
            }
        }
    }
}
