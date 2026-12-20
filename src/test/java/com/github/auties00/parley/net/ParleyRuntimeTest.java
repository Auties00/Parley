package com.github.auties00.parley.net;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("ParleyRuntime")
class ParleyRuntimeTest {
    @Nested
    @DisplayName("defaults")
    class Defaults {
        @Test
        @DisplayName("are one shared instance with the system clocks and no network stack")
        void shared() {
            var runtime = ParleyRuntime.defaults();
            assertSame(runtime, ParleyRuntime.defaults());
            assertSame(MonotonicClock.system(), runtime.clock());
            assertEquals(InstantSource.system(), runtime.wallClock());
            assertTrue(runtime.networkStack().isEmpty());
        }

        @Test
        @DisplayName("start virtual threads named by each role's hint")
        void virtualThreadsNamedByRole() {
            for (var role : ParleyThreadRole.values()) {
                var thread = ParleyRuntime.defaults().threads(role).newThread(() -> {
                });
                assertTrue(thread.isVirtual(), role.toString());
                assertTrue(thread.getName().startsWith(role.nameHint()), thread.getName());
            }
        }

        @Test
        @DisplayName("hand out the same factory for a role on every call")
        void stableFactories() {
            for (var role : ParleyThreadRole.values()) {
                assertSame(ParleyRuntime.defaults().threads(role), ParleyRuntime.defaults().threads(role));
            }
        }
    }

    @Nested
    @DisplayName("builder")
    class Builders {
        @Test
        @DisplayName("sets every role at once, and one role over it")
        void allRolesThenOne() {
            var all = new AtomicInteger();
            var readers = new AtomicInteger();
            var runtime = ParleyRuntime.builder()
                    .threads(counting(all))
                    .threads(ParleyThreadRole.READER, counting(readers))
                    .build();
            for (var role : ParleyThreadRole.values()) {
                runtime.threads(role).newThread(() -> {
                });
            }
            assertEquals(1, readers.get());
            assertEquals(ParleyThreadRole.values().length - 1, all.get());
        }

        @Test
        @DisplayName("replaces single-role factories when every role is set afterwards")
        void allRolesAfterOne() {
            var all = new AtomicInteger();
            var readers = new AtomicInteger();
            var runtime = ParleyRuntime.builder()
                    .threads(ParleyThreadRole.READER, counting(readers))
                    .threads(counting(all))
                    .build();
            runtime.threads(ParleyThreadRole.READER).newThread(() -> {
            });
            assertEquals(0, readers.get());
            assertEquals(1, all.get());
        }

        @Test
        @DisplayName("keeps the clocks and the stack it is given, and toBuilder copies them")
        void clocksAndStack() {
            MonotonicClock clock = () -> 42;
            var wall = InstantSource.fixed(Instant.EPOCH);
            var stack = NetworkStack.system(Thread.ofVirtual().factory());
            var runtime = ParleyRuntime.builder().clock(clock).wallClock(wall).networkStack(stack).build();
            assertSame(clock, runtime.clock());
            assertSame(wall, runtime.wallClock());
            assertSame(stack, runtime.networkStack().orElseThrow());
            assertSame(stack, runtime.networkStackOrSystem());
            var copy = runtime.toBuilder().build();
            assertNotSame(runtime, copy);
            assertSame(clock, copy.clock());
            assertSame(wall, copy.wallClock());
            assertSame(stack, copy.networkStack().orElseThrow());
        }

        @Test
        @DisplayName("toBuilder keeps the factories the runtime was given")
        void toBuilderKeepsFactories() {
            var readers = new AtomicInteger();
            var runtime = ParleyRuntime.builder().threads(ParleyThreadRole.READER, counting(readers)).build();
            var copy = runtime.toBuilder().build();
            copy.threads(ParleyThreadRole.READER).newThread(() -> {
            });
            assertEquals(1, readers.get());
            assertSame(runtime.threads(ParleyThreadRole.READER), copy.threads(ParleyThreadRole.READER));
        }

        @Test
        @DisplayName("refuses null arguments")
        void nulls() {
            var builder = ParleyRuntime.builder();
            assertThrows(NullPointerException.class, () -> builder.clock(null));
            assertThrows(NullPointerException.class, () -> builder.wallClock(null));
            assertThrows(NullPointerException.class, () -> builder.threads((ThreadFactory) null));
            assertThrows(NullPointerException.class, () -> builder.threads(null, Thread.ofVirtual().factory()));
            assertThrows(NullPointerException.class, () -> builder.networkStack(null));
        }
    }

    @Nested
    @DisplayName("role resolution")
    class Roles {
        @Test
        @DisplayName("maps a single factory of a runtime to the same runtime's factory of another role")
        void singleFactory() {
            var runtime = ParleyRuntime.builder().build();
            for (var given : ParleyThreadRole.values()) {
                assertSame(runtime.asSingleFactory(given), runtime.asSingleFactory(given));
                for (var wanted : ParleyThreadRole.values()) {
                    assertSame(runtime.threads(wanted),
                            ParleyRuntime.roleThreads(runtime.asSingleFactory(given), wanted));
                }
            }
        }

        @Test
        @DisplayName("leaves a factory threads(role) returned as it is, so it creates every thread of a layer")
        void roleFactoryStaysPlain() {
            var counted = new CountingRuntime();
            var readers = counted.runtime().threads(ParleyThreadRole.READER);
            for (var wanted : ParleyThreadRole.values()) {
                assertSame(readers, ParleyRuntime.roleThreads(readers, wanted));
            }
            counted.runtime().asSingleFactory(ParleyThreadRole.PACER).newThread(() -> {
            });
            assertEquals(1, counted.count(ParleyThreadRole.PACER));
        }

        @Test
        @DisplayName("leaves any other factory as it is")
        void plainFactory() {
            ThreadFactory plain = Thread.ofVirtual().factory();
            assertSame(plain, ParleyRuntime.roleThreads(plain, ParleyThreadRole.TIMER));
        }

        @Test
        @DisplayName("maps every role of a runtime built from another runtime's single factory to that runtime's roles")
        void builtFromSingleFactory() {
            var counted = new CountingRuntime();
            var runtime = ParleyRuntime.builder()
                    .threads(counted.runtime().asSingleFactory(ParleyThreadRole.READER)).build();
            runtime.threads(ParleyThreadRole.PACER).newThread(() -> {
            });
            assertEquals(1, counted.count(ParleyThreadRole.PACER));
            assertEquals(0, counted.count(ParleyThreadRole.READER));
        }

        @Test
        @DisplayName("sets every role of a runtime built from another runtime's role factory to that one factory")
        void builtFromRoleFactory() {
            var counted = new CountingRuntime();
            var runtime = ParleyRuntime.builder().threads(counted.runtime().threads(ParleyThreadRole.READER)).build();
            runtime.threads(ParleyThreadRole.PACER).newThread(() -> {
            });
            assertEquals(0, counted.count(ParleyThreadRole.PACER));
            assertEquals(1, counted.count(ParleyThreadRole.READER));
        }
    }

    @Nested
    @DisplayName("network stack")
    class Stacks {
        @Test
        @DisplayName("builds one system stack whose own threads are short-lived ones")
        void systemStack() {
            var runtime = new CountingRuntime();
            var stack = runtime.runtime().networkStackOrSystem();
            assertSame(stack, runtime.runtime().networkStackOrSystem());
            stack.threadFactory().newThread(() -> {
            });
            assertEquals(1, runtime.count(ParleyThreadRole.SHORT_LIVED));
        }

        @Test
        @DisplayName("reads a system stack, port range included, on reader threads")
        void systemReaders() {
            var runtime = ParleyRuntime.builder().build();
            var system = NetworkStack.system(Thread.ofVirtual().factory());
            assertSame(runtime.threads(ParleyThreadRole.READER), runtime.readerThreads(system));
            assertSame(runtime.threads(ParleyThreadRole.READER),
                    runtime.readerThreads(system.withPortRange(new PortRange(40000, 40100))));
        }

        @Test
        @DisplayName("reads a stack of the application's own on the stack's own factory")
        void customReaders() {
            var runtime = ParleyRuntime.builder().build();
            ThreadFactory own = Thread.ofVirtual().factory();
            var custom = new ForwardingStack(NetworkStack.system(own), own);
            assertSame(own, runtime.readerThreads(custom));
            var single = new ForwardingStack(NetworkStack.system(own), runtime.asSingleFactory(ParleyThreadRole.TIMER));
            assertSame(runtime.threads(ParleyThreadRole.READER), runtime.readerThreads(single));
            var plain = new ForwardingStack(NetworkStack.system(own), runtime.threads(ParleyThreadRole.TIMER));
            assertSame(runtime.threads(ParleyThreadRole.TIMER), runtime.readerThreads(plain));
        }
    }

    @Test
    @DisplayName("names each role with a distinct hint")
    void distinctHints() {
        var hints = java.util.Arrays.stream(ParleyThreadRole.values()).map(ParleyThreadRole::nameHint).distinct().count();
        assertEquals(ParleyThreadRole.values().length, hints);
    }

    @Test
    @DisplayName("passes a fixed wall clock through unchanged")
    void wallClock() {
        var wall = InstantSource.fixed(Instant.parse("2026-01-01T00:00:00Z"));
        assertEquals(wall.instant().atZone(ZoneOffset.UTC),
                ParleyRuntime.builder().wallClock(wall).build().wallClock().instant().atZone(ZoneOffset.UTC));
    }

    private static ThreadFactory counting(AtomicInteger count) {
        var delegate = Thread.ofVirtual().factory();
        return task -> {
            count.incrementAndGet();
            return delegate.newThread(task);
        };
    }

    /// A stack of the application's own: every call goes to the system stack, with its own thread factory.
    private record ForwardingStack(NetworkStack delegate, ThreadFactory threadFactory) implements NetworkStack {
        @Override
        public DatagramEndpoint bindUdp(java.net.InetSocketAddress local) throws java.io.IOException {
            return delegate.bindUdp(local);
        }

        @Override
        public StreamConnection connectTcp(java.net.InetSocketAddress remote, java.time.Duration timeout)
                throws java.io.IOException {
            return delegate.connectTcp(remote, timeout);
        }

        @Override
        public StreamConnection connectTls(java.net.InetSocketAddress remote, String serverName,
                                           java.time.Duration timeout) throws java.io.IOException {
            return delegate.connectTls(remote, serverName, timeout);
        }

        @Override
        public StreamListener listenTcp(java.net.InetSocketAddress local) throws java.io.IOException {
            return delegate.listenTcp(local);
        }

        @Override
        public java.util.List<NetworkInterfaceAddress> interfaceAddresses() throws java.io.IOException {
            return delegate.interfaceAddresses();
        }
    }
}
