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
}
