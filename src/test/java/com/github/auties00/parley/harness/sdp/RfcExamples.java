package com.github.auties00.parley.harness.sdp;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/// The examples the RFCs give, from `rfc-examples.txt`, which their own grammar must accept.
public final class RfcExamples {
    private RfcExamples() {
    }

    /// One example.
    ///
    /// @param id     the identifier
    /// @param module the module of the rule
    /// @param rule   the rule
    /// @param input  the text the rule must match, line ends applied
    /// @param lines  the lines as the RFC writes them, unfolded
    /// @param source where the RFC gives it
    public record Example(String id, String module, String rule, String input, List<String> lines, String source) {
    }

    /// {@return every example, in file order}
    public static List<Example> load() {
        var path = "/com/github/auties00/parley/harness/sdp/rfc-examples.txt";
        String text;
        try (InputStream input = RfcExamples.class.getResourceAsStream(path)) {
            if (input == null) {
                throw new IllegalStateException("missing " + path);
            }
            text = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
        var examples = new ArrayList<Example>();
        String[] header = null;
        var lines = new ArrayList<String>();
        for (var line : (text.replace("\r\n", "\n") + "\n=== end").split("\n")) {
            if (line.startsWith("#")) {
                continue;
            }
            if (line.startsWith("=== ")) {
                if (header != null) {
                    examples.add(example(header, lines));
                }
                header = line.substring(4).split(" ", 5);
                lines = new ArrayList<>();
            } else if (!line.isEmpty()) {
                lines.add(line);
            }
        }
        return List.copyOf(examples);
    }

    private static Example example(String[] header, List<String> lines) {
        var input = switch (header[3]) {
            case "description" -> String.join("\r\n", lines) + "\r\n";
            case "line" -> lines.getFirst() + "\r\n";
            case "text" -> lines.getFirst();
            default -> throw new IllegalStateException("unknown example form " + header[3]);
        };
        return new Example(header[0], header[1], header[2], input, List.copyOf(lines), header[4]);
    }
}
