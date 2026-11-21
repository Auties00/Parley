package com.github.auties00.parley.diagnostics;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Member;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the documentation of every published declaration (a `public` or `protected` declaration of a public
/// type in an exported package) links only to published types and members. The javadoc is built with
/// `show=protected`, so a link to a package-private constant renders as its bare name and the reader never sees the
/// value it stands for. The declarations and links are read from the sources, the targets resolved by reflection; a
/// link whose type cannot be resolved is left to doclint.
@DisplayName("published documentation links")
class PublishedDocLinksTest {
    private static final Path SOURCES = Path.of("src", "main", "java");
    private static final Pattern EXPORTS = Pattern.compile("^\\s*exports\\s+([\\w.]+)\\s*;", Pattern.MULTILINE);
    private static final Pattern IMPORT = Pattern.compile("^import\\s+([\\w.]+)\\s*;", Pattern.MULTILINE);
    private static final Pattern FULL_REFERENCE = Pattern.compile("\\[[^\\]]*]\\[([^\\]]+)]");
    private static final Pattern SHORT_REFERENCE = Pattern.compile("\\[([^\\]\\[]+)](?![\\[(])");
    private static final Pattern SEE = Pattern.compile("^@see\\s+([\\w.#]+(\\([^)]*\\))?)");
    private static final Pattern REFERENCE = Pattern.compile("([A-Za-z_][\\w.]*)?(#\\w+)?(\\([^)]*\\))?");
    private static final Pattern PUBLISHED = Pattern.compile("^\\s*(public|protected)\\b");
    private static final Pattern TOP_LEVEL = Pattern.compile(
            "^public\\s+(?:(?:abstract|final|sealed|non-sealed|static|strictfp)\\s+)*"
                    + "(?:class|interface|enum|record|@interface)\\s+(\\w+)");

    @Test
    @DisplayName("links no package-private or private member from a published declaration")
    void publishedLinksArePublished() throws IOException {
        var moduleInfo = Files.readString(SOURCES.resolve("module-info.java"));
        var exported = new TreeSet<String>();
        EXPORTS.matcher(moduleInfo).results().forEach(result -> exported.add(result.group(1)));
        assertTrue(!exported.isEmpty(), "no exported package found in " + SOURCES.toAbsolutePath());
        var problems = new ArrayList<String>();
        var checked = 0;
        for (var pkg : exported) {
            try (var files = Files.list(SOURCES.resolve(pkg.replace('.', '/')))) {
                for (var file : files.filter(path -> path.toString().endsWith(".java")).sorted().toList()) {
                    checked += check(pkg, file, problems);
                }
            }
        }
        assertTrue(checked > 100, "only " + checked + " links checked");
        assertTrue(problems.isEmpty(), "published docs link unpublished elements:\n" + String.join("\n", problems));
    }

    @Test
    @DisplayName("quotes the member cap RtpSession's class doc states")
    void quotedMemberCap() {
        // The class doc says 4,096 members; the member table takes its capacity from the demultiplexer
        org.junit.jupiter.api.Assertions.assertEquals(4096,
                com.github.auties00.parley.rtp.session.RtpDemuxer.MAX_BINDINGS);
    }

    /// Checks one source file and returns the links it checked.
    private static int check(String pkg, Path file, List<String> problems) throws IOException {
        var lines = Files.readAllLines(file);
        var source = String.join("\n", lines);
        var topLevel = lines.stream().map(TOP_LEVEL::matcher).filter(java.util.regex.Matcher::find)
                .map(matcher -> matcher.group(1)).findFirst();
        if (topLevel.isEmpty()) {
            return 0;
        }
        var owner = load(pkg + "." + topLevel.get());
        if (owner.isEmpty()) {
            return 0;
        }
        var imports = new ArrayList<String>();
        IMPORT.matcher(source).results().forEach(result -> imports.add(result.group(1)));
        var checked = 0;
        var index = 0;
        while (index < lines.size()) {
            if (!lines.get(index).strip().startsWith("///")) {
                index++;
                continue;
            }
            var start = index;
            var block = new ArrayList<String>();
            while (index < lines.size() && lines.get(index).strip().startsWith("///")) {
                block.add(lines.get(index).strip().substring(3).strip());
                index++;
            }
            var declaration = index;
            while (declaration < lines.size() && (lines.get(declaration).strip().startsWith("@")
                    || lines.get(declaration).isBlank())) {
                declaration++;
            }
            if (declaration >= lines.size() || !PUBLISHED.matcher(lines.get(declaration)).find()) {
                continue;
            }
            for (var reference : references(block)) {
                checked++;
                var problem = problem(reference, pkg, owner.get(), imports);
                if (problem.isPresent()) {
                    problems.add(SOURCES.relativize(file).toString().replace('\\', '/') + ":" + (start + 1) + ": ["
                            + reference + "] " + problem.get());
                }
            }
        }
        return checked;
    }

    /// {@return the program element references of a doc comment, outside code spans and snippets}
    private static List<String> references(List<String> block) {
        var result = new ArrayList<String>();
        var inSnippet = false;
        var inFence = false;
        for (var line : block) {
            if (line.startsWith("```")) {
                inFence = !inFence;
                continue;
            }
            if (line.startsWith("{@snippet")) {
                inSnippet = true;
            }
            if (inSnippet || inFence) {
                if (line.equals("}")) {
                    inSnippet = false;
                }
                continue;
            }
            var text = line.replace("\\[", "(").replace("\\]", ")").replaceAll("`[^`]*`", "``");
            var see = SEE.matcher(text);
            if (see.find()) {
                result.add(see.group(1));
            }
            var full = FULL_REFERENCE.matcher(text);
            while (full.find()) {
                result.add(full.group(1).strip());
            }
            var shortened = SHORT_REFERENCE.matcher(FULL_REFERENCE.matcher(text).replaceAll(""));
            while (shortened.find()) {
                result.add(shortened.group(1).strip());
            }
        }
        result.removeIf(reference -> !REFERENCE.matcher(reference).matches() || reference.isEmpty()
                || reference.startsWith("http"));
        return result;
    }

    /// {@return why a reference names an unpublished element, or empty when it is published or unresolvable}
    private static Optional<String> problem(String reference, String pkg, Class<?> owner, List<String> imports) {
        var hash = reference.indexOf('#');
        var typeName = hash < 0 ? stripArguments(reference) : reference.substring(0, hash);
        Optional<Class<?>> type = typeName.isEmpty() ? Optional.of(owner) : resolve(typeName, pkg, owner, imports);
        if (type.isEmpty()) {
            return Optional.empty();
        }
        if (!isPublished(type.get())) {
            return Optional.of("names the unpublished type " + type.get().getName());
        }
        if (hash < 0) {
            return Optional.empty();
        }
        var member = stripArguments(reference.substring(hash + 1));
        var candidates = new ArrayList<Class<?>>();
        candidates.add(type.get());
        if (typeName.isEmpty()) {
            collectNested(owner, candidates);
        }
        var found = false;
        for (var candidate : candidates) {
            for (var match : members(candidate, member)) {
                found = true;
                var modifiers = match.getModifiers();
                if (Modifier.isPublic(modifiers) || Modifier.isProtected(modifiers)) {
                    return Optional.empty();
                }
            }
        }
        return found ? Optional.of("names a member published docs leave out") : Optional.empty();
    }

    /// {@return the fields and methods named `name` declared by a type or its supertypes}
    private static List<Member> members(Class<?> type, String name) {
        var result = new ArrayList<Member>();
        var pending = new ArrayList<Class<?>>();
        pending.add(type);
        while (!pending.isEmpty()) {
            var current = pending.removeLast();
            if (current == null || current == Object.class) {
                continue;
            }
            for (var field : current.getDeclaredFields()) {
                if (field.getName().equals(name)) {
                    result.add(field);
                }
            }
            for (var method : current.getDeclaredMethods()) {
                if (method.getName().equals(name) && !method.isSynthetic()) {
                    result.add(method);
                }
            }
            pending.add(current.getSuperclass());
            pending.addAll(List.of(current.getInterfaces()));
        }
        return result;
    }

    /// Adds every type nested in `type`, at any depth.
    private static void collectNested(Class<?> type, List<Class<?>> into) {
        for (var nested : type.getDeclaredClasses()) {
            into.add(nested);
            collectNested(nested, into);
        }
    }

    /// {@return whether the published javadoc documents a type: it and every type enclosing it is public or
    /// protected}
    private static boolean isPublished(Class<?> type) {
        for (var current = type; current != null; current = current.getEnclosingClass()) {
            var modifiers = current.getModifiers();
            if (!Modifier.isPublic(modifiers) && !Modifier.isProtected(modifiers)) {
                return false;
            }
        }
        return true;
    }

    /// {@return the type a reference names, as javadoc resolves it from a file of `pkg`}
    private static Optional<Class<?>> resolve(String name, String pkg, Class<?> owner, List<String> imports) {
        var first = name.contains(".") ? name.substring(0, name.indexOf('.')) : name;
        var rest = name.contains(".") ? name.substring(name.indexOf('.')).replace('.', '$') : "";
        var candidates = new ArrayList<String>();
        if (owner.getSimpleName().equals(first)) {
            candidates.add(owner.getName() + rest);
        }
        candidates.add(owner.getName() + "$" + first + rest);
        for (var imported : imports) {
            if (imported.endsWith("." + first)) {
                candidates.add(imported + rest);
            }
        }
        candidates.add(pkg + "." + first + rest);
        candidates.add("java.lang." + first + rest);
        candidates.add(name);
        for (var candidate : candidates) {
            var loaded = load(candidate);
            if (loaded.isPresent()) {
                return loaded;
            }
        }
        return Optional.empty();
    }

    /// {@return `reference` without its parenthesized parameter list}
    private static String stripArguments(String reference) {
        var paren = reference.indexOf('(');
        return paren < 0 ? reference : reference.substring(0, paren);
    }

    /// {@return the class of a binary name, without initializing it, or empty when there is none}
    private static Optional<Class<?>> load(String name) {
        try {
            return Optional.of(Class.forName(name, false, PublishedDocLinksTest.class.getClassLoader()));
        } catch (ClassNotFoundException | LinkageError exception) {
            return Optional.empty();
        }
    }
}
