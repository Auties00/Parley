package com.github.auties00.parley.harness.sdp.abnf;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/// Reads one ABNF rule (RFC 5234 section 4, RFC 7405 section 2.2) into [AbnfElement]s.
///
/// The reader takes the rule grammar of RFC 5234 with one allowance the RFCs need: an empty alternative (`a / ; empty`
/// of RFC 4585, which its erratum 2853 calls invalid ABNF) reads as [AbnfElement.Empty], so that the module holding
/// it loads; the errata module replaces those rules. Rule names are case-insensitive, as RFC 5234 section 2.1 says.
final class AbnfParser {
    private final String text;
    private int position;

    private AbnfParser(String text) {
        this.text = text;
    }

    /// A rule as written: the name, whether it is an incremental alternative (`=/`), and the definition.
    record Parsed(String name, boolean incremental, AbnfElement body) {
    }

    /// {@return `source` without its comments: a `;` outside a quoted string or a prose value ends the line}
    static String stripComments(String source) {
        var result = new StringBuilder();
        for (var line : source.split("\n", -1)) {
            var quoted = false;
            var prose = false;
            var end = line.length();
            for (var i = 0; i < line.length(); i++) {
                var c = line.charAt(i);
                if (quoted) {
                    quoted = c != '"';
                } else if (prose) {
                    prose = c != '>';
                } else if (c == '"') {
                    quoted = true;
                } else if (c == '<') {
                    prose = true;
                } else if (c == ';') {
                    end = i;
                    break;
                }
            }
            result.append(line, 0, end).append('\n');
        }
        return result.toString();
    }

    /// {@return the rule held in `text`, comments already stripped}
    ///
    /// @throws IllegalArgumentException if the text is not one rule
    static Parsed parseRule(String text) {
        var parser = new AbnfParser(text);
        var name = parser.name();
        parser.blanks();
        if (!parser.take('=')) {
            throw new IllegalArgumentException("no '=' after " + name);
        }
        var incremental = parser.take('/');
        var body = parser.alternation();
        parser.blanks();
        if (parser.position != text.length()) {
            throw new IllegalArgumentException("unexpected '" + text.substring(parser.position).strip() + "'");
        }
        return new Parsed(name, incremental, body);
    }

    private String name() {
        blanks();
        var start = position;
        if (position >= text.length() || !isAlpha(text.charAt(position))) {
            throw new IllegalArgumentException("a rule name must start with a letter at " + position);
        }
        while (position < text.length() && (isAlpha(text.charAt(position)) || isDigit(text.charAt(position))
                || text.charAt(position) == '-')) {
            position++;
        }
        return text.substring(start, position);
    }

    private AbnfElement alternation() {
        var options = new ArrayList<AbnfElement>();
        options.add(concatenation());
        while (true) {
            blanks();
            if (!take('/')) {
                break;
            }
            options.add(concatenation());
        }
        return options.size() == 1 ? options.getFirst() : new AbnfElement.Alt(List.copyOf(options));
    }

    private AbnfElement concatenation() {
        var items = new ArrayList<AbnfElement>();
        while (true) {
            blanks();
            if (position >= text.length() || text.charAt(position) == '/' || text.charAt(position) == ')'
                    || text.charAt(position) == ']') {
                break;
            }
            items.add(repetition());
        }
        if (items.isEmpty()) {
            return new AbnfElement.Empty();
        }
        return items.size() == 1 ? items.getFirst() : new AbnfElement.Seq(List.copyOf(items));
    }

    private AbnfElement repetition() {
        var start = position;
        var min = digits();
        var star = take('*');
        int low;
        int high;
        if (star) {
            low = min < 0 ? 0 : min;
            var max = digits();
            high = max < 0 ? Integer.MAX_VALUE : max;
        } else if (min >= 0) {
            low = min;
            high = min;
        } else {
            return element();
        }
        if (position >= text.length() || Character.isWhitespace(text.charAt(position))) {
            throw new IllegalArgumentException("a repeat without an element at " + start);
        }
        return new AbnfElement.Rep(low, high, element());
    }

    private AbnfElement element() {
        var c = text.charAt(position);
        if (c == '(') {
            position++;
            var inner = alternation();
            blanks();
            expect(')');
            return inner;
        }
        if (c == '[') {
            position++;
            var inner = alternation();
            blanks();
            expect(']');
            return new AbnfElement.Rep(0, 1, inner);
        }
        if (c == '"') {
            return quoted(false);
        }
        if (c == '<') {
            var end = text.indexOf('>', position);
            if (end < 0) {
                throw new IllegalArgumentException("an unclosed prose value");
            }
            var prose = text.substring(position + 1, end);
            position = end + 1;
            return new AbnfElement.Prose(prose.replaceAll("\\s+", " ").strip());
        }
        if (c == '%') {
            position++;
            var kind = Character.toLowerCase(text.charAt(position++));
            return switch (kind) {
                case 's' -> quoted(true);
                case 'i' -> quoted(false);
                case 'x' -> numeric(16);
                case 'd' -> numeric(10);
                case 'b' -> numeric(2);
                default -> throw new IllegalArgumentException("unknown %" + kind);
            };
        }
        if (isAlpha(c)) {
            return new AbnfElement.Ref(name(), null);
        }
        throw new IllegalArgumentException("unexpected '" + c + "' at " + position);
    }

    private AbnfElement quoted(boolean caseSensitive) {
        expect('"');
        var end = text.indexOf('"', position);
        if (end < 0) {
            throw new IllegalArgumentException("an unclosed string");
        }
        var value = text.substring(position, end);
        position = end + 1;
        for (var i = 0; i < value.length(); i++) {
            if (value.charAt(i) < 0x20 || value.charAt(i) > 0x7E) {
                throw new IllegalArgumentException("a quoted string holds a character outside %x20-7E");
            }
        }
        return new AbnfElement.Text(value.getBytes(StandardCharsets.US_ASCII), caseSensitive);
    }

    private AbnfElement numeric(int radix) {
        var first = number(radix);
        if (take('-')) {
            return new AbnfElement.Range(first, number(radix));
        }
        if (position < text.length() && text.charAt(position) == '.') {
            var items = new ArrayList<AbnfElement>();
            items.add(new AbnfElement.Range(first, first));
            while (take('.')) {
                var next = number(radix);
                items.add(new AbnfElement.Range(next, next));
            }
            return new AbnfElement.Seq(List.copyOf(items));
        }
        return new AbnfElement.Range(first, first);
    }

    private int number(int radix) {
        var start = position;
        while (position < text.length() && Character.digit(text.charAt(position), radix) >= 0) {
            position++;
        }
        if (start == position) {
            throw new IllegalArgumentException("a numeric value without digits at " + start);
        }
        return Integer.parseInt(text.substring(start, position), radix);
    }

    /// {@return the decimal number at the position, or -1 when there is none}
    private int digits() {
        var start = position;
        while (position < text.length() && isDigit(text.charAt(position))) {
            position++;
        }
        return start == position ? -1 : Integer.parseInt(text.substring(start, position));
    }

    private void blanks() {
        while (position < text.length() && Character.isWhitespace(text.charAt(position))) {
            position++;
        }
    }

    private boolean take(char c) {
        if (position < text.length() && text.charAt(position) == c) {
            position++;
            return true;
        }
        return false;
    }

    private void expect(char c) {
        if (!take(c)) {
            throw new IllegalArgumentException("expected '" + c + "' at " + position);
        }
    }

    private static boolean isAlpha(char c) {
        return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z';
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }
}
