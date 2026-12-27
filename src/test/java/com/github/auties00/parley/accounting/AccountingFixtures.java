package com.github.auties00.parley.accounting;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Test classes with a known fate for every test, which `TestAccountingListenerTest` runs through a launcher of its
/// own; surefire never runs them, since it selects only top-level classes named like tests, and these are static
/// nested classes of a class that is not.
///
/// The fates are counted by hand in each class's comment, so the listener's record is checked against the design of
/// the fixture and against JUnit's own summary listener, not against itself.
final class AccountingFixtures {
    private AccountingFixtures() {
    }

    /// Ten tests: passed `passes`, two of `values` and the first factory test (4); failed `fails`, `throwsError`
    /// and `values[3]` (3); aborted `aborts` and the second factory test (2); skipped `disabled` (1).
    static final class Mixed {
        @Test
        void passes() {
        }

        @Test
        void fails() {
            fail("planned failure");
        }

        @Test
        void throwsError() {
            throw new IllegalStateException("planned error");
        }

        @Test
        void aborts() {
            assumeTrue(false, "planned assumption");
        }

        @Test
        @Disabled("planned skip")
        void disabled() {
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 2, 3})
        void values(int value) {
            assertTrue(value < 3, "planned parameter failure");
        }

        @TestFactory
        List<DynamicTest> factory() {
            return List.of(DynamicTest.dynamicTest("dynamic passes", () -> {
            }), DynamicTest.dynamicTest("dynamic aborts", () -> assumeTrue(false, "planned dynamic assumption")));
        }
    }

    /// Two tests, both blocked: the container fails before either starts.
    static final class BeforeAllFails {
        @BeforeAll
        static void setUp() {
            throw new IllegalStateException("planned container failure");
        }

        @Test
        void first() {
        }

        @Test
        void second() {
        }
    }

    /// Two tests, both blocked: the container's assumption does not hold.
    static final class BeforeAllAborts {
        @BeforeAll
        static void setUp() {
            assumeTrue(false, "planned container assumption");
        }

        @Test
        void first() {
        }

        @Test
        void second() {
        }
    }

    /// Two tests, both skipped with the container.
    @Disabled("planned class skip")
    static final class DisabledClass {
        @Test
        void first() {
        }

        @Test
        void second() {
        }
    }

    /// Two tests, both passed, one of them in a nested class.
    static final class WithNested {
        @Test
        void outer() {
        }

        @Nested
        final class Inner {
            @Test
            void inner() {
            }
        }
    }

    /// One container holding a dynamic test with a URI source, which surefire reports under the container's display
    /// name, and one without a source of its own, which it reports under the factory's class; both pass.
    static final class UriSourced {
        @TestFactory
        List<DynamicNode> factory() {
            return List.of(DynamicContainer.dynamicContainer("Seeds.target", List.of(
                    DynamicTest.dynamicTest("seed one.bin", URI.create("file:///seeds/one.bin"), () -> {
                    }),
                    DynamicTest.dynamicTest("no source", () -> {
                    }))));
        }
    }
}
