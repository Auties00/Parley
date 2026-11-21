package com.github.auties00.parley.bytes;

import com.github.auties00.parley.diagnostics.ContextLogger;

import java.lang.System.Logger.Level;

/// Chooses the [ByteKernels] of the process on first use.
final class KernelSelection {
    /// The chosen kernels.
    static final ByteKernels INSTANCE = select();

    private KernelSelection() {
        throw new AssertionError("KernelSelection cannot be instantiated");
    }

    /// {@return the vectorized kernels when they can run and are not disabled, the scalar ones otherwise}
    private static ByteKernels select() {
        if ("false".equalsIgnoreCase(System.getProperty(ByteKernels.VECTOR_PROPERTY))) {
            return ScalarByteKernels.INSTANCE;
        }
        try {
            // Checked first so that VectorByteKernels, which links against the Vector API, is never loaded without it
            if (!readVectorModule()) {
                return ScalarByteKernels.INSTANCE;
            }
            var kernels = VectorByteKernels.create();
            return kernels == null ? ScalarByteKernels.INSTANCE : kernels;
        } catch (LinkageError | RuntimeException exception) {
            var logger = ContextLogger.of(ByteKernels.class);
            if (logger.isLoggable(Level.DEBUG)) {
                logger.log(Level.DEBUG, "the vectorized byte kernels are unavailable", exception);
            }
            return ScalarByteKernels.INSTANCE;
        }
    }

    /// Makes Parley's module read `jdk.incubator.vector` when the boot layer resolved it.
    ///
    /// The module descriptor names no incubating module, not even through `requires static`: javac warns about every
    /// incubating module the resolved modules name, so such a directive would fail the `-Werror` build of every
    /// application that compiles against Parley without `--release`. Parley is compiled with `--add-reads` instead,
    /// and reads the module at run time from here, before [VectorByteKernels] links against it.
    ///
    /// @return whether the module is in the boot layer, and so readable
    static boolean readVectorModule() {
        var vector = ModuleLayer.boot().findModule("jdk.incubator.vector");
        if (vector.isEmpty()) {
            return false;
        }
        KernelSelection.class.getModule().addReads(vector.get());
        return true;
    }
}
