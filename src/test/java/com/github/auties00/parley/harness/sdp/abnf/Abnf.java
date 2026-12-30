package com.github.auties00.parley.harness.sdp.abnf;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/// A set of ABNF grammars (RFC 5234, with the case-sensitive strings of RFC 7405), read from the modules under
/// `harness/sdp/abnf` of the test resources, which `tools/sdp/extract-abnf.py` copies from the RFC texts.
///
/// A module is one file. A rule name is resolved in the module that holds the reference, then in each module its
/// `;@uses` lines name, in order, looking only at the rules those modules define themselves. A module that `;@refines`
/// another holds a copy of that module's rules, resolved in its own namespace, with its own rules in place of those of
/// the same name (RFC 4568 section 9.2 refines section 9.1). An incremental alternative (`=/`) of a rule the module
/// does not define extends the rule a reference from the module would find (RFC 5576 extends the `attribute` of
/// RFC 4566). A rule of the `errata` module replaces the rule its `;@errata` line names.
///
/// A prose value (`<...>`) of the forms the RFCs use for a rule of another RFC (`<ALPHA definition from RFC 5234>`,
/// `<Defined in RFC 3986>`, `<as defined in [RFC4566]>`) refers to that rule, the named one or the one being defined,
/// with RFC 4566 read as its successor RFC 8866 and RFC 2234 and RFC 4234 as RFC 5234. A prose value that names no
/// loaded module stays unbound, and matching through it throws [UnboundRuleException]: it never matches silently.
public final class Abnf {
    /// The modules, read once.
    private static final List<String> MODULES = List.of("rfc5234", "rfc2327", "rfc3986", "rfc8866", "rfc8839",
            "rfc8840", "rfc6544", "rfc8285", "rfc4585", "rfc5104", "rfc8830", "rfc5576", "rfc8851", "rfc8853",
            "rfc8841", "rfc3605", "rfc8122", "rfc4145", "rfc8842", "rfc5888", "rfc4568", "rfc4568srtp", "rfc7064",
            "rfc7065");

    /// The RFCs another RFC is read as: their successors, which keep the rule names.
    private static final Map<String, String> SUCCESSORS = Map.of("rfc4566", "rfc8866", "rfc2234", "rfc5234",
            "rfc4234", "rfc5234", "rfc2327", "rfc2327");

    private static final Pattern PROSE_NAMED = Pattern.compile("^\\s*([A-Za-z][A-Za-z0-9-]*)\\s+definition\\s+from\\s+"
            + "\\[?RFC\\s*(\\d+)\\]?\\s*$");
    private static final Pattern PROSE_DEFINED = Pattern.compile("^\\s*(?:as\\s+)?defined\\s+in\\s+(?:section\\s+[\\d.]+"
            + "\\s+of\\s+)?\\[?RFC\\s*(\\d+)\\]?\\s*$", Pattern.CASE_INSENSITIVE);

    private static volatile Abnf shared;

    /// The modules by name.
    private final Map<String, Module> modules = new LinkedHashMap<>();

    /// The problems found while reading and linking, each naming its module and rule.
    private final List<String> problems = new ArrayList<>();

    private Abnf() {
    }

    /// {@return the grammars of every module, read and linked once per JVM}
    public static Abnf load() {
        var current = shared;
        if (current == null) {
            synchronized (Abnf.class) {
                current = shared;
                if (current == null) {
                    current = new Abnf();
                    current.read();
                    shared = current;
                }
            }
        }
        return current;
    }

    /// {@return a grammar read from `texts`, by module name, for the engine's own tests}
    ///
    /// @param texts the module texts, in reading order
    public static Abnf of(Map<String, String> texts) {
        var abnf = new Abnf();
        for (var entry : texts.entrySet()) {
            abnf.parseModule(entry.getKey(), entry.getValue());
        }
        abnf.link();
        return abnf;
    }

    /// {@return the problems found while reading and linking; empty when every module read and every name resolved}
    public List<String> problems() {
        return List.copyOf(problems);
    }

    /// {@return the names of the loaded modules}
    public List<String> moduleNames() {
        return List.copyOf(modules.keySet());
    }

    /// {@return the rules a module defines itself, by lowercase name, with the text they were read from}
    ///
    /// @param module the module
    public Map<String, String> ruleTexts(String module) {
        var result = new LinkedHashMap<String, String>();
        var found = modules.get(module);
        if (found != null) {
            for (var rule : found.own.values()) {
                result.put(rule.name, rule.text);
            }
        }
        return result;
    }

    /// {@return the rule `name` as a reference from `module` resolves it}
    ///
    /// @param module the module the reference is made from
    /// @param name   the rule name, in any case
    /// @throws IllegalArgumentException if the module is not loaded or the name does not resolve
    public Rule rule(String module, String name) {
        var found = modules.get(module);
        if (found == null) {
            throw new IllegalArgumentException("no ABNF module " + module);
        }
        return resolve(found, name).orElseThrow(() -> new IllegalArgumentException("no rule " + name + " in "
                + module));
    }

    /// {@return a matcher of `input`, encoded as UTF-8, the octets ABNF describes}
    ///
    /// @param input the text
    public AbnfMatcher matcher(String input) {
        return new AbnfMatcher(input.getBytes(StandardCharsets.UTF_8));
    }

    /// {@return whether `input` is exactly one `rule` of `module`}
    public boolean matches(String module, String rule, String input) {
        return matcher(input).matchesWhole(rule(module, rule));
    }

    /// {@return the derivation of `input` as `rule` of `module`, if `input` is one}
    public Optional<AbnfNode> parse(String module, String rule, String input) {
        return matcher(input).derive(rule(module, rule));
    }

    /// Reads and links every module from the class path.
    private void read() {
        for (var name : MODULES) {
            parseModule(name, resource(name + ".abnf"));
        }
        parseModule("errata", resource("errata.abnf"));
        link();
    }

    private static String resource(String name) {
        var path = "/com/github/auties00/parley/harness/sdp/abnf/" + name;
        try (InputStream input = Abnf.class.getResourceAsStream(path)) {
            if (input == null) {
                throw new IllegalStateException("missing ABNF resource " + path);
            }
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }

    /// Parses the text of one module.
    private void parseModule(String name, String text) {
        var module = new Module(name);
        modules.put(name, module);
        var current = new StringBuilder();
        String errataTarget = null;
        String errataRule = null;
        for (var raw : text.split("\n", -1)) {
            var line = raw.endsWith("\r") ? raw.substring(0, raw.length() - 1) : raw;
            if (line.startsWith(";@")) {
                var parts = line.substring(2).trim().split("\\s+");
                switch (parts[0]) {
                    case "module" -> {
                        if (!parts[1].equals(name)) {
                            problems.add(name + ": declares itself module " + parts[1]);
                        }
                    }
                    case "uses" -> module.uses.add(parts[1]);
                    case "refines" -> module.refines = parts[1];
                    case "errata" -> {
                        flush(module, current, errataTarget, errataRule);
                        errataTarget = parts[1];
                        errataRule = parts[2];
                    }
                    case "source" -> {
                    }
                    default -> problems.add(name + ": unknown directive " + line);
                }
                continue;
            }
            if (line.startsWith(";")) {
                // a comment in the first column ends the rule before it and belongs to none
                flush(module, current, errataTarget, errataRule);
                continue;
            }
            if (!line.isEmpty() && !Character.isWhitespace(line.charAt(0))) {
                flush(module, current, errataTarget, errataRule);
            }
            current.append(line).append('\n');
        }
        flush(module, current, errataTarget, errataRule);
    }

    /// Parses the rule held in `text`, if any, into `module`, then clears `text`.
    private void flush(Module module, StringBuilder text, String errataTarget, String errataRule) {
        var source = text.toString();
        text.setLength(0);
        var stripped = AbnfParser.stripComments(source).strip();
        if (stripped.isEmpty()) {
            return;
        }
        try {
            var parsed = AbnfParser.parseRule(stripped);
            var rule = new Rule(module.name, parsed.name(), source.strip());
            if (errataTarget != null) {
                if (!parsed.name().equalsIgnoreCase(errataRule)) {
                    problems.add("errata: the correction of " + errataRule + " defines " + parsed.name());
                }
                module.errata.add(new Errata(errataTarget, parsed.name().toLowerCase(Locale.ROOT), parsed.body(),
                        rule));
                return;
            }
            var key = parsed.name().toLowerCase(Locale.ROOT);
            if (parsed.incremental()) {
                var own = module.own.get(key);
                if (own != null) {
                    own.body = AbnfElement.alternatives(own.body, parsed.body());
                } else {
                    module.extensions.add(new Extension(key, parsed.body()));
                }
                return;
            }
            if (module.own.containsKey(key)) {
                problems.add(module.name + ": rule " + parsed.name() + " defined twice");
                return;
            }
            rule.body = parsed.body();
            module.own.put(key, rule);
        } catch (IllegalArgumentException exception) {
            problems.add(module.name + ": cannot read " + stripped.lines().findFirst().orElse("") + ": "
                    + exception.getMessage());
        }
    }

    /// Applies refinements, errata and extensions, then resolves every reference.
    private void link() {
        for (var module : modules.values()) {
            if (module.refines != null) {
                var base = modules.get(module.refines);
                if (base == null) {
                    problems.add(module.name + ": refines the missing module " + module.refines);
                    continue;
                }
                for (var rule : base.own.values()) {
                    if (!module.own.containsKey(rule.name.toLowerCase(Locale.ROOT))) {
                        var copy = new Rule(module.name, rule.name, rule.text);
                        copy.body = rule.body;
                        copy.copied = true;
                        module.own.put(rule.name.toLowerCase(Locale.ROOT), copy);
                    }
                }
            }
        }
        for (var module : modules.values()) {
            for (var errata : module.errata) {
                var target = modules.get(errata.module());
                if (target == null || !target.own.containsKey(errata.rule())) {
                    problems.add("errata: no rule " + errata.rule() + " in " + errata.module());
                    continue;
                }
                var rule = target.own.get(errata.rule());
                rule.body = errata.body();
                rule.errata = errata.correction().text;
                // a module refining the target keeps its copy in step
                for (var other : modules.values()) {
                    var copy = other.own.get(errata.rule());
                    if (copy != null && copy.copied && errata.module().equals(other.refines)) {
                        copy.body = errata.body();
                    }
                }
            }
        }
        for (var module : modules.values()) {
            for (var extension : module.extensions) {
                var target = resolveAcrossUses(module, extension.rule());
                if (target.isEmpty()) {
                    problems.add(module.name + ": extends the unknown rule " + extension.rule());
                    continue;
                }
                // the extension's own names are those of the module that writes it
                var bound = bind(module, target.get(), extension.body());
                target.get().body = AbnfElement.alternatives(target.get().body, bound);
            }
        }
        for (var module : modules.values()) {
            for (var rule : module.own.values()) {
                rule.body = bind(module, rule, rule.body);
            }
        }
    }

    /// {@return `element` with every reference bound to its rule}
    private AbnfElement bind(Module module, Rule rule, AbnfElement element) {
        return switch (element) {
            case AbnfElement.Alt alt -> new AbnfElement.Alt(alt.options().stream()
                    .map(option -> bind(module, rule, option)).toList());
            case AbnfElement.Seq seq -> new AbnfElement.Seq(seq.items().stream()
                    .map(item -> bind(module, rule, item)).toList());
            case AbnfElement.Rep rep -> new AbnfElement.Rep(rep.min(), rep.max(), bind(module, rule, rep.item()));
            case AbnfElement.Ref ref when ref.rule() != null -> ref;
            case AbnfElement.Ref ref -> {
                var target = resolve(module, ref.name());
                if (target.isEmpty()) {
                    problems.add(module.name + ": rule " + rule.name + " names the unknown rule " + ref.name());
                    yield new AbnfElement.Unbound(ref.name() + " (unresolved in " + module.name + ")");
                }
                yield new AbnfElement.Ref(ref.name(), target.get());
            }
            case AbnfElement.Prose prose -> bindProse(module, rule, prose);
            default -> element;
        };
    }

    /// {@return the rule a prose value names, or an unbound element}
    private AbnfElement bindProse(Module module, Rule rule, AbnfElement.Prose prose) {
        String target = null;
        String name = rule.name;
        var named = PROSE_NAMED.matcher(prose.text());
        var defined = PROSE_DEFINED.matcher(prose.text());
        if (named.matches()) {
            name = named.group(1);
            target = "rfc" + named.group(2);
        } else if (defined.matches()) {
            target = "rfc" + defined.group(1);
        }
        if (target == null) {
            return new AbnfElement.Unbound(prose.text());
        }
        target = SUCCESSORS.getOrDefault(target, target);
        var found = modules.get(target);
        if (found == null) {
            return new AbnfElement.Unbound(prose.text());
        }
        if (found == module && name.equalsIgnoreCase(rule.name)) {
            return new AbnfElement.Unbound(prose.text() + " (names itself)");
        }
        var resolved = resolve(found, name);
        if (resolved.isEmpty()) {
            problems.add(module.name + ": rule " + rule.name + " names " + name + " in " + target + ", which has none");
            return new AbnfElement.Unbound(prose.text());
        }
        return new AbnfElement.Ref(name, resolved.get());
    }

    /// {@return the rule a reference from `module` to `name` resolves to}
    private Optional<Rule> resolve(Module module, String name) {
        var key = name.toLowerCase(Locale.ROOT);
        var own = module.own.get(key);
        if (own != null) {
            return Optional.of(own);
        }
        return resolveAcrossUses(module, key);
    }

    /// {@return the rule `name` as the modules `module` uses define it}
    private Optional<Rule> resolveAcrossUses(Module module, String name) {
        var key = name.toLowerCase(Locale.ROOT);
        for (var use : module.uses) {
            var used = modules.get(use);
            if (used == null) {
                continue;
            }
            var rule = used.own.get(key);
            if (rule != null) {
                return Optional.of(rule);
            }
        }
        return Optional.empty();
    }

    /// One module.
    private static final class Module {
        private final String name;
        private final List<String> uses = new ArrayList<>();
        private final Map<String, Rule> own = new LinkedHashMap<>();
        private final List<Extension> extensions = new ArrayList<>();
        private final List<Errata> errata = new ArrayList<>();
        private String refines;

        private Module(String name) {
            this.name = name;
        }
    }

    /// An incremental alternative of a rule another module defines.
    private record Extension(String rule, AbnfElement body) {
    }

    /// A correction of a rule.
    private record Errata(String module, String rule, AbnfElement body, Rule correction) {
    }

    /// A rule.
    public static final class Rule {
        /// The module that defines it.
        private final String module;

        /// The name as written.
        private final String name;

        /// The text it was read from.
        private final String text;

        /// The definition; bound once the grammar is linked.
        private AbnfElement body;

        /// Whether a refining module copied it from the module it refines.
        private boolean copied;

        /// The text of the erratum that replaced the definition, or `null`.
        private String errata;

        private Rule(String module, String name, String text) {
            this.module = module;
            this.name = name;
            this.text = text;
        }

        /// {@return the module that defines the rule}
        public String module() {
            return module;
        }

        /// {@return the name as written}
        public String name() {
            return name;
        }

        /// {@return the definition}
        AbnfElement body() {
            return body;
        }

        /// {@return the text of the erratum that replaced the definition, if one did}
        public Optional<String> errata() {
            return Optional.ofNullable(errata);
        }

        @Override
        public String toString() {
            return module + ":" + name;
        }
    }
}
