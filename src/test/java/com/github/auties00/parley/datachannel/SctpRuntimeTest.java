package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/// Covers [SctpConfig#withRuntime(ParleyRuntime)] and the roles an SCTP transport starts its threads in.
@DisplayName("SCTP with a runtime")
class SctpRuntimeTest {
    @Test
    @DisplayName("takes the runtime's timer factory in place of the default only")
    void configuration() {
        var runtime = ParleyRuntime.builder().build();
        assertSame(runtime.asSingleFactory(ParleyThreadRole.TIMER), SctpConfig.defaults().withRuntime(runtime).threadFactory());
        ThreadFactory factory = Thread.ofVirtual().factory();
        assertSame(factory, SctpConfig.defaults().withThreadFactory(factory).withRuntime(runtime).threadFactory());
        assertSame(factory, SctpConfig.defaults().withRuntime(runtime).withThreadFactory(factory).threadFactory());
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("starts the listeners of a transport configured with a runtime on the runtime's listener role")
    void listeners() {
        var counted = new CountingRuntime();
        var pipe = LoopbackDatagramTransport.pair();
        try (var transport = SctpTransport.overDatagrams(pipe[0],
                SctpConfig.defaults().withRuntime(counted.runtime()));
             var _ = transport.addListener(_ -> {
             });
             var _ = transport.addListener(_ -> {
             })) {
            assertEquals(2, counted.count(ParleyThreadRole.LISTENER));
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
        }
    }
}
