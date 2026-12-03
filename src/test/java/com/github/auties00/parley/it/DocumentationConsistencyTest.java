package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the main sources' documentation agrees with itself and with the README, on the points the compiler
/// and doclint do not see: doc comments attached to no declaration, section headings that repeat each other, and the
/// README's threading rules against the callbacks the API documents as running on Parley's own threads and the
/// listeners its types take, the module's threading contract, and the samples that write encoded frames.
@DisplayName("documentation consistency")
class DocumentationConsistencyTest {
    private static final Path MAIN = Path.of("src", "main", "java");
    private static final Pattern MUST_NOT_BLOCK = Pattern.compile("must (?:not|neither)\\s+(?:///\\s*)?block");
    private static final Pattern JAVA_BLOCK = Pattern.compile("```java\\R(.*?)```", Pattern.DOTALL);
    private static final Pattern NAMED_LISTENER = Pattern.compile(
            "the ((?:[a-z]+ )*(?:listener|receiver)) of an? `(\\w+)`(?: or an? `(\\w+)`)?");
    private static final Set<String> HEADING_FILLER = Set.of("and", "or", "the", "a", "an", "of", "to", "in", "on", "for", "with");

    /// {@return every Java source of the main tree}
    private static List<Path> sources() throws IOException {
        try (Stream<Path> files = Files.walk(MAIN)) {
            return files.filter(file -> file.toString().endsWith(".java")).sorted().toList();
        }
    }

    /// {@return the README's threading section, up to the next heading}
    private static String threadingSection() throws IOException {
        var readme = Files.readString(Path.of("README.md"));
        var start = readme.indexOf("### Threading");
        assertTrue(start >= 0, "the README has a threading section");
        var end = readme.indexOf("\n#", start + 1);
        return end < 0 ? readme.substring(start) : readme.substring(start, end);
    }

    @Test
    @DisplayName("every doc comment is attached to a declaration")
    void noDanglingDocComments() throws IOException {
        var problems = new ArrayList<String>();
        for (var file : sources()) {
            var lines = Files.readAllLines(file);
            for (var i = 0; i < lines.size(); i++) {
                if (!lines.get(i).strip().startsWith("///")) {
                    continue;
                }
                var start = i;
                while (i + 1 < lines.size() && lines.get(i + 1).strip().startsWith("///")) {
                    i++;
                }
                var next = i + 1 < lines.size() ? lines.get(i + 1).strip() : "";
                if (next.isEmpty() || next.startsWith("}") || next.startsWith("//")) {
                    problems.add(file + ":" + (start + 1));
                }
            }
        }
        assertEquals(List.of(), problems, "doc comments followed by no declaration");
    }

    @Test
    @DisplayName("no doc comment has two section headings that name the same topic")
    void distinctHeadings() throws IOException {
        var problems = new ArrayList<String>();
        for (var file : sources()) {
            var lines = Files.readAllLines(file);
            var owners = new HashMap<String, String>();
            var fenced = false;
            for (var line : lines) {
                var text = line.strip();
                if (!text.startsWith("///")) {
                    owners.clear();
                    fenced = false;
                    continue;
                }
                var body = text.substring(3).strip();
                if (body.startsWith("```")) {
                    fenced = !fenced;
                    continue;
                }
                if (fenced || !body.startsWith("# ")) {
                    continue;
                }
                var heading = body.substring(2).strip();
                for (var word : heading.toLowerCase(Locale.ROOT).split("[^a-z0-9]+")) {
                    if (word.isEmpty() || HEADING_FILLER.contains(word)) {
                        continue;
                    }
                    var previous = owners.putIfAbsent(word, heading);
                    if (previous != null && !previous.equals(heading)) {
                        problems.add(file + ": '" + previous + "' and '" + heading + "'");
                    }
                }
            }
        }
        assertEquals(List.of(), problems, "headings that cover the same topic");
    }

    @Test
    @DisplayName("the README's threading section names every callback that must not block")
    void nonBlockingCallbacksNamed() throws IOException {
        var section = threadingSection();
        assertFalse(section.contains("nothing takes a callback"),
                "the README must not claim that no callback has to return quickly");
        var missing = new TreeSet<String>();
        for (var file : sources()) {
            var name = file.getFileName().toString();
            if (name.equals("package-info.java") || name.equals("module-info.java")) {
                continue;
            }
            if (MUST_NOT_BLOCK.matcher(Files.readString(file)).find()) {
                var type = name.substring(0, name.length() - ".java".length());
                if (!section.contains("`" + type + "`")) {
                    missing.add(type);
                }
            }
        }
        assertEquals(Set.of(), missing, "types documenting a callback that must not block, absent from the README");
    }

    @Test
    @DisplayName("every sample that follows the encoder's codec names it on the frames it writes")
    void codecFollowingSamplesNameTheirCodec() throws IOException {
        var unsafe = new ArrayList<String>();
        var readme = Files.readString(Path.of("README.md"));
        var blocks = JAVA_BLOCK.matcher(readme);
        while (blocks.find()) {
            if (followsCodecWithoutNamingIt(blocks.group(1))) {
                unsafe.add("README.md:" + (readme.substring(0, blocks.start()).lines().count() + 1));
            }
        }
        for (var file : sources()) {
            var text = Files.readString(file);
            for (var at = text.indexOf("{@snippet"); at >= 0; at = text.indexOf("{@snippet", at + 1)) {
                var depth = 0;
                var end = at;
                do {
                    var c = text.charAt(end++);
                    depth += c == '{' ? 1 : c == '}' ? -1 : 0;
                } while (depth > 0 && end < text.length());
                if (followsCodecWithoutNamingIt(text.substring(at, end))) {
                    unsafe.add(file + ":" + (text.substring(0, at).lines().count() + 1));
                }
            }
        }
        assertEquals(List.of(), unsafe,
                "samples that switch codec on EncodingChanged but write frames that name no codec");
    }

    /// {@return whether a sample follows the negotiated codec and writes frames without naming it}
    ///
    /// Such a sample sends the frames its encoder writes after a codec change, before the event reaches it, under
    /// the new codec's payload type.
    private static boolean followsCodecWithoutNamingIt(String sample) {
        return sample.contains("EncodingChanged") && sample.contains(".write(") && !sample.contains("withCodec(");
    }

    @Test
    @DisplayName("every listener the README's threading section credits to a type is one that type takes")
    void namedListenersExist() throws IOException, ClassNotFoundException {
        var section = threadingSection().replaceAll("\\s+", " ");
        var missing = new TreeSet<String>();
        var listeners = NAMED_LISTENER.matcher(section);
        while (listeners.find()) {
            var words = listeners.group(1).strip().split(" ");
            var name = new StringBuilder(words[0]);
            for (var i = 1; i < words.length; i++) {
                name.append(Character.toUpperCase(words[i].charAt(0))).append(words[i].substring(1));
            }
            var setter = "set" + Character.toUpperCase(name.charAt(0)) + name.substring(1);
            for (var owner : new String[]{listeners.group(2), listeners.group(3)}) {
                if (owner == null) {
                    continue;
                }
                var methods = publicMethodNames(type(owner));
                if (!methods.contains(name.toString()) && !methods.contains(setter)) {
                    missing.add(owner + "." + name);
                }
            }
        }
        assertEquals(Set.of(), missing, "listeners the README names that their type does not take");
    }

    @Test
    @DisplayName("the module overview and the README stack name every RTP transport the transport package exports")
    void transportOverviewNamesEveryRtpTransport() throws IOException {
        var moduleInfo = Files.readAllLines(MAIN.resolve("module-info.java"));
        var row = moduleInfo.stream()
                .filter(line -> line.startsWith("/// | [com.github.auties00.parley.transport] |"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("the module overview has a row for the transport package"));
        var readme = Files.readString(Path.of("README.md"));
        var node = Pattern.compile("\\w+\\[\"transport<br/>([^\"]*)\"\\]").matcher(readme);
        assertTrue(node.find(), "the README stack diagram has a transport node");
        var label = node.group(1).toLowerCase(Locale.ROOT);
        var missing = new TreeSet<String>();
        var expected = new ArrayList<String>();
        for (var type : com.github.auties00.parley.transport.RtpTransport.class.getPermittedSubclasses()) {
            expected.add(type.getSimpleName());
            var kind = type.getSimpleName().replaceFirst("(?:Rtp)?Transport$", "").toLowerCase(Locale.ROOT);
            if (!label.contains(kind)) {
                missing.add("README transport node: " + kind);
            }
        }
        expected.add(com.github.auties00.parley.transport.MediaTransport.class.getSimpleName());
        for (var name : expected) {
            if (!row.contains("`" + name + "`")) {
                missing.add("module overview: " + name);
            }
        }
        assertEquals(Set.of(), missing, "RTP transports the overviews leave out");
    }

    @Test
    @DisplayName("every RTP send method that lists its exceptions lists the one a packet shorter than a header throws")
    void rtpSendsDocumentShortPackets() throws IOException {
        // the transports refuse fewer than 12 bytes (RTP fixed header) or 8 (RTCP header and sender SSRC), and a
        // forwarding method that writes its own @throws list hides the refusal unless it repeats it
        var send = Pattern.compile("^\\s*(?:public\\s+)?void\\s+(sendRtp|sendRetainedRtp|sendRtcp)\\(ByteBuffer\\b");
        var missing = new TreeSet<String>();
        for (var source : sources()) {
            var lines = Files.readAllLines(source);
            for (var index = 0; index < lines.size(); index++) {
                var method = send.matcher(lines.get(index));
                if (!method.find()) {
                    continue;
                }
                var doc = new ArrayList<String>();
                var line = index - 1;
                while (line >= 0 && lines.get(line).trim().startsWith("@")) {
                    line--;
                }
                while (line >= 0 && lines.get(line).trim().startsWith("///")) {
                    doc.add(lines.get(line).trim());
                    line--;
                }
                var throwsTags = doc.stream().filter(text -> text.startsWith("/// @throws")).toList();
                if (!throwsTags.isEmpty()
                        && throwsTags.stream().noneMatch(text -> text.contains("IllegalArgumentException"))) {
                    missing.add(MAIN.relativize(source) + ":" + (index + 1) + " " + method.group(1));
                }
            }
        }
        assertEquals(Set.of(), missing, "RTP send methods whose @throws list leaves out the short-packet refusal");
    }

    @Test
    @DisplayName("every public method that a caller can see refuse a call documents the refusal")
    void refusalsDocumented() throws IOException {
        // Each entry: the source, the start of the method's declaration, and the exception its body throws for a
        // reason the caller can act on (the implicit setLocalDescription in have-remote-pranswer, a thread factory
        // that refuses the DTMF player)
        var expected = List.of(
                List.of("peer/PeerConnection.java", "public JsepDescription setLocalDescription()",
                        "@throws InvalidStateException", "HAVE_REMOTE_PRANSWER"),
                List.of("peer/DtmfSender.java", "public void insertDtmf(String tones)",
                        "@throws OperationErrorException", ""),
                List.of("peer/DtmfSender.java", "public void insertDtmf(String tones, Duration",
                        "@throws OperationErrorException", "thread factory"));
        var missing = new TreeSet<String>();
        for (var entry : expected) {
            var source = MAIN.resolve("com/github/auties00/parley").resolve(entry.get(0));
            var lines = Files.readAllLines(source);
            var index = 0;
            while (index < lines.size() && !lines.get(index).trim().startsWith(entry.get(1))) {
                index++;
            }
            assertTrue(index < lines.size(), "no declaration " + entry.get(1) + " in " + source);
            var doc = new StringBuilder();
            var line = index - 1;
            while (line >= 0 && lines.get(line).trim().startsWith("@")) {
                line--;
            }
            while (line >= 0 && lines.get(line).trim().startsWith("///")) {
                doc.insert(0, lines.get(line).trim().substring(3).trim() + " ");
                line--;
            }
            var text = doc.toString();
            var tag = text.indexOf(entry.get(2));
            if (tag < 0) {
                missing.add(entry.get(1) + ": " + entry.get(2));
                continue;
            }
            var next = text.indexOf("@", tag + 1);
            var description = next < 0 ? text.substring(tag) : text.substring(tag, next);
            if (!description.contains(entry.get(3))) {
                missing.add(entry.get(1) + ": " + entry.get(2) + " naming " + entry.get(3));
            }
        }
        assertEquals(Set.of(), missing, "refusals the documentation leaves out");
    }

    /// {@return the class of the main sources with a simple name}
    private static Class<?> type(String simpleName) throws IOException, ClassNotFoundException {
        var file = sources().stream()
                .filter(source -> source.getFileName().toString().equals(simpleName + ".java"))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no main source declares " + simpleName));
        var binaryName = MAIN.relativize(file).toString().replace('\\', '.').replace('/', '.');
        return Class.forName(binaryName.substring(0, binaryName.length() - ".java".length()), false,
                DocumentationConsistencyTest.class.getClassLoader());
    }

    /// {@return the names of the public methods of a type and of its public nested types}
    private static Set<String> publicMethodNames(Class<?> type) {
        var names = new TreeSet<String>();
        for (var method : type.getMethods()) {
            names.add(method.getName());
        }
        for (var nested : type.getClasses()) {
            names.addAll(publicMethodNames(nested));
        }
        return names;
    }

    @Test
    @DisplayName("the module's threading section states that the lower layers' callbacks must not block")
    void moduleThreadingScopesEventStreams() throws IOException {
        var module = Files.readString(MAIN.resolve("module-info.java"));
        var start = module.indexOf("/// # Threading");
        assertTrue(start >= 0, "the module doc has a threading section");
        var end = module.indexOf("/// #", start + 1);
        var section = (end < 0 ? module.substring(start) : module.substring(start, end)).replaceAll("\\s*///\\s*", " ");
        assertTrue(MUST_NOT_BLOCK.matcher(section).find(),
                "the threading section must say which callbacks must not block, not only that events arrive "
                        + "through blocking streams: " + section);
    }

    @Test
    @DisplayName("the module's and the README's threading sections give an SCTP association no reader thread")
    void sctpAssociationHasNoReaderThread() throws IOException {
        // The association runs over a push transport, so the socket starts only its timer and writer; packets are
        // processed on the DTLS transport's receiving thread (DataChannelEdgesTest.threadFactory counts 2 threads)
        var module = Files.readString(MAIN.resolve("module-info.java"));
        var start = module.indexOf("/// # Threading");
        var end = module.indexOf("/// #", start + 1);
        var moduleSection = (end < 0 ? module.substring(start) : module.substring(start, end))
                .replaceAll("\\s*///\\s*", " ");
        var readmeSection = threadingSection().replaceAll("\\s+", " ");
        var readerThread = Pattern.compile("reader, timer (?:and|or) writer threads? of each SCTP association"
                + "|SCTP associations' reader");
        var receivingThread = Pattern.compile("SCTP association starts no reader thread: it processes each packet, "
                + "and hands each message to its data channel, on the thread the DTLS transport received");
        for (var section : List.of(moduleSection, readmeSection)) {
            assertFalse(readerThread.matcher(section).find(), "an SCTP association has no reader thread: " + section);
            assertTrue(receivingThread.matcher(section).find(),
                    "the section says the association processes packets on the DTLS receiving thread: " + section);
        }
    }
}
