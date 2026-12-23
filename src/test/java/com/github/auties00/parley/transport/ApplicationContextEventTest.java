package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextEvent;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.JfrCapture;
import com.github.auties00.parley.diagnostics.LogContext;
import jdk.jfr.Label;
import jdk.jfr.Name;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Code of the application's own, outside the diagnostics package, records JFR events and logs with the context of
/// the stack it runs in, through the exported diagnostics.
@DisplayName("an application's own diagnostics")
class ApplicationContextEventTest {
    /// An event of the application's own, declared outside the package of its base.
    @Name("test.ApplicationEvent")
    @Label("Application Event")
    static final class ApplicationEvent extends ContextEvent {
        @Label("Value")
        int value;
    }

    @Test
    @DisplayName("records the context of the work its event is raised in, on a thread the context was bound to")
    void recordsContext() throws Exception {
        try (var capture = JfrCapture.of("test.ApplicationEvent")) {
            var context = LogContext.current().withComponent("relay");
            var seen = new AtomicReference<LogContext>();
            var done = new CountDownLatch(1);
            Thread.ofVirtual().start(context.bind(() -> {
                seen.set(LogContext.current());
                var event = new ApplicationEvent();
                event.context(LogContext.current());
                event.value = 7;
                event.commit();
                ContextLogger.of(ApplicationContextEventTest.class).log(System.Logger.Level.DEBUG, "an event");
                done.countDown();
            }));
            assertTrue(done.await(5, TimeUnit.SECONDS));
            assertEquals("relay", seen.get().component().orElseThrow());
            var recorded = capture.await("test.ApplicationEvent", _ -> true);
            assertEquals("relay", recorded.getString("component"));
            assertEquals(7, recorded.getInt("value"));
        }
    }
}
