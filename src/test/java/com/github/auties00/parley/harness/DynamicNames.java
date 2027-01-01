package com.github.auties00.parley.harness;

import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.DynamicNode;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/// The display name of every dynamic test of a test factory, by the name surefire's reports give it.
///
/// Surefire names a dynamic test by its factory and its position (`scenarios()[12]`, `replay()[2][1]` in a
/// container), so a new test before it renames it. The display name (`seed-367591436`,
/// `jsep-pair/answer-red-order.trace`) stays. A factory that passes its tests through [#recorded] writes
/// `<harness dir>/dynamic-names/<class> <factory>.tsv` (the harness dir is `parley.harness.dir`, `target/harness` by
/// default), one line per test: the surefire name, a tab, the display name, with the names of its containers before
/// it joined by `/`. A known-failure row names the test by its display name, and whoever matches it with a report
/// reads the surefire name through this file.
public final class DynamicNames {
    private DynamicNames() {
        throw new AssertionError("DynamicNames cannot be instantiated");
    }

    /// {@return the stream of `nodes`, after writing the names of their tests; a container is returned as an equal
    /// one, since reading its children consumes them}
    ///
    /// @param testClass the test class
    /// @param factory   the factory method's name, without parentheses
    /// @param nodes     the factory's nodes, in the order it returns them
    public static Stream<DynamicNode> recorded(Class<?> testClass, String factory, List<DynamicNode> nodes) {
        var lines = new StringBuilder("# surefire name\tdisplay name\n");
        var kept = append(lines, factory + "()", "", nodes);
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"), "dynamic-names");
        try {
            Files.createDirectories(directory);
            Files.writeString(directory.resolve(testClass.getName() + " " + factory + ".tsv"), lines,
                    StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot write the names of " + testClass.getName() + "." + factory,
                    exception);
        }
        return kept.stream();
    }

    /// {@return `nodes`, each container rebuilt with the children it had, after writing their names to `lines`}
    private static List<DynamicNode> append(StringBuilder lines, String prefix, String path,
                                            List<? extends DynamicNode> nodes) {
        var kept = new ArrayList<DynamicNode>();
        for (var index = 0; index < nodes.size(); index++) {
            var node = nodes.get(index);
            var name = prefix + "[" + (index + 1) + "]";
            var display = path.isEmpty() ? node.getDisplayName() : path + "/" + node.getDisplayName();
            if (node instanceof DynamicContainer container) {
                var children = append(lines, name, display, container.getChildren()
                        .map(child -> (DynamicNode) child).toList());
                kept.add(DynamicContainer.dynamicContainer(container.getDisplayName(), children.stream()));
            } else {
                lines.append(name).append('\t').append(display.replace('\t', ' ')).append('\n');
                kept.add(node);
            }
        }
        return kept;
    }
}
