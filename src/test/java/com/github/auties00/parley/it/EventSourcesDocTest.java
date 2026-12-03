package com.github.auties00.parley.it;

import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the README's threading section and the module overview name exactly the peer-layer types that have
/// an event stream: the public types of the peer package that declare `events()`, plus [DataChannel].
@DisplayName("The documented event sources")
class EventSourcesDocTest {
    private static final Pattern CODE_SPAN = Pattern.compile("`([A-Z][A-Za-z]+)`");

    private static final Pattern LINK = Pattern.compile("\\[com\\.github\\.auties00\\.parley\\.[a-z.]+\\.([A-Z][A-Za-z]+)]");

    /// {@return the simple names of the public peer-layer types that declare a public `events()` stream}
    private static Set<String> eventSources() throws IOException {
        var names = new TreeSet<String>();
        var location = PeerConnection.class.getProtectionDomain().getCodeSource().getLocation();
        var directory = Path.of(URI.create(location.toString())).resolve("com/github/auties00/parley/peer");
        try (var entries = Files.list(directory)) {
            var classes = entries.map(path -> path.getFileName().toString())
                    .filter(file -> file.endsWith(".class") && !file.contains("$"))
                    .map(file -> "com.github.auties00.parley.peer." + file.substring(0, file.length() - 6))
                    .toList();
            for (var name : classes) {
                Class<?> type;
                try {
                    type = Class.forName(name, false, PeerConnection.class.getClassLoader());
                } catch (ClassNotFoundException exception) {
                    throw new AssertionError(exception);
                }
                if (Modifier.isPublic(type.getModifiers()) && declaresEvents(type)) {
                    names.add(type.getSimpleName());
                }
            }
        }
        assertTrue(declaresEvents(DataChannel.class));
        names.add(DataChannel.class.getSimpleName());
        return names;
    }

    private static boolean declaresEvents(Class<?> type) {
        return Arrays.stream(type.getDeclaredMethods())
                .anyMatch(method -> method.getName().equals("events") && method.getParameterCount() == 0
                        && Modifier.isPublic(method.getModifiers())
                        && EventStream.class.isAssignableFrom(method.getReturnType()));
    }

    @Test
    @DisplayName("the README's threading section names each one")
    void readme() throws IOException {
        var readme = Files.readString(Path.of("README.md"));
        var start = readme.indexOf("- The event streams and listeners of the peer layer (");
        assertTrue(start >= 0, "the README's threading bullet");
        var list = readme.substring(start, readme.indexOf(")", start));
        var named = new TreeSet<String>();
        CODE_SPAN.matcher(list.substring(0, list.indexOf(", and the channel event listener") < 0
                ? list.length() : list.indexOf(", and the channel event listener"))).results()
                .forEach(match -> named.add(match.group(1)));
        assertEquals(eventSources(), named);
        assertTrue(!list.contains("transceivers"), "transceivers have no events");
    }

    @Test
    @DisplayName("the module overview names each one")
    void moduleInfo() throws IOException {
        var source = Files.readString(Path.of("src", "main", "java", "module-info.java"));
        var start = source.indexOf("/// The peer layer ");
        assertTrue(start >= 0, "the module overview's threading paragraph");
        var paragraph = source.substring(start, source.indexOf("///\n", start) < 0
                ? source.indexOf("///\r\n", start) : source.indexOf("///\n", start));
        var named = new TreeSet<String>();
        LINK.matcher(paragraph).results().forEach(match -> named.add(match.group(1)));
        named.remove("EventStream");
        assertEquals(eventSources(), named);
        assertTrue(!paragraph.contains("transceivers"), "transceivers have no events");
    }
}
