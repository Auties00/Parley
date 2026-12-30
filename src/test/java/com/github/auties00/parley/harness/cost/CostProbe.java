package com.github.auties00.parley.harness.cost;

import java.util.Arrays;
import java.util.List;

/// The main class of the JVM a cost check starts: it loads the library through a [CountingLoader], runs one
/// [CostWorkload] through [CostRunner] and prints the report, then `INSTRUMENTED <classes> <methods>`, a line
/// `UNINSTRUMENTED <class: reason>` per class the loader could not instrument, and `END` last, so a report cut short
/// is told from a complete one.
///
/// The JVM runs on the class path, not the module path, so the loader can define the library's classes in a module
/// of its own; [CostCheck] gives it the options that make the allocation figure depend on the code alone.
public final class CostProbe {
    private CostProbe() {
        throw new AssertionError();
    }

    /// Runs the workload named by the first argument at the sizes of the second, separated by commas.
    public static void main(String[] arguments) throws Exception {
        // before any library class starts: every `new SecureRandom()` and `SecureRandom.getInstance("DRBG")` the
        // library makes then draws fixed values, as FixedRandom does for ThreadLocalRandom
        if (java.security.Security.insertProviderAt(new FixedDraws(), 1) != 1) {
            throw new IllegalStateException("the provider of fixed draws is not the first provider");
        }
        var sizes = Arrays.stream(arguments[1].split(",")).mapToInt(Integer::parseInt).toArray();
        var loader = new CountingLoader(ClassLoader.getSystemClassLoader());
        loader.preload();
        var methods = loader.methods();
        var runner = Class.forName(CostRunner.class.getName(), true, loader);
        if (runner.getClassLoader() != loader) {
            throw new IllegalStateException("the runner was not loaded by the counting loader");
        }
        var report = (String) runner.getMethod("run", String.class, int[].class, List.class)
                .invoke(null, arguments[0], sizes, methods);
        var out = new StringBuilder(report);
        out.append("INSTRUMENTED ").append(loader.instrumented()).append(' ').append(methods.size()).append('\n');
        for (var failure : loader.failures()) {
            out.append("UNINSTRUMENTED ").append(failure).append('\n');
        }
        out.append("END\n");
        System.out.print(out);
        System.out.flush();
    }

    /// A provider of `SecureRandom` draws from a fixed seed, first in the provider list of the measuring JVM, so that
    /// the library's secure random values (SSRCs, ICE credentials, tie breakers, DTLS randoms) are the same in every
    /// run. Each instance starts from the same seed and ignores the seeds it is given.
    public static final class FixedDraws extends java.security.Provider {
        /// Registers the fixed draws as the provider's only `SecureRandom` services, under the default name and the
        /// names the library asks for.
        public FixedDraws() {
            super("ParleyCostFixedDraws", "1", "SecureRandom of fixed draws for the cost check");
            for (var algorithm : List.of("FixedDraws", "DRBG", "SHA1PRNG", "NativePRNG")) {
                putService(new Service(this, "SecureRandom", algorithm, Spi.class.getName(), null, null));
            }
        }

        /// The draws of one `SecureRandom`: a `java.util.Random` of the fixed seed.
        public static final class Spi extends java.security.SecureRandomSpi {
            private final java.util.Random random = new java.util.Random(0x5EED_C057L);

            /// Creates the draws, from the fixed seed.
            public Spi() {
            }

            @Override
            protected void engineSetSeed(byte[] seed) {
            }

            @Override
            protected void engineNextBytes(byte[] bytes) {
                random.nextBytes(bytes);
            }

            @Override
            protected byte[] engineGenerateSeed(int length) {
                var seed = new byte[length];
                random.nextBytes(seed);
                return seed;
            }
        }
    }
}
