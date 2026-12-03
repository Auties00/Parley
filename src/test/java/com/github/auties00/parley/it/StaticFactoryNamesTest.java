package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// No public static method of an exported type shares its name with a public instance method of the same type.
///
/// Java lets a static method be called through an instance expression, so a factory named like an accessor or a
/// wither (`info.withQp(30).keyFrame(1280, 720)`) compiles, builds a fresh value and drops every setting of the
/// receiver; javac warns only under `-Xlint:static`.
@DisplayName("static factory names")
class StaticFactoryNamesTest {
    /// {@return every public type of an exported package, read from the directory the classes were compiled to}
    private static List<Class<?>> exportedTypes() throws IOException, URISyntaxException, ClassNotFoundException {
        var module = PeerConnection.class.getModule();
        var root = Path.of(PeerConnection.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        assertTrue(Files.isDirectory(root), "the classes are read from a directory: " + root);
        var result = new ArrayList<Class<?>>();
        try (var files = Files.walk(root)) {
            for (var file : files.filter(path -> path.toString().endsWith(".class")).toList()) {
                var name = root.relativize(file).toString().replace(file.getFileSystem().getSeparator(), ".");
                name = name.substring(0, name.length() - ".class".length());
                if (name.endsWith("module-info") || name.endsWith("package-info")) {
                    continue;
                }
                var type = Class.forName(name, false, PeerConnection.class.getClassLoader());
                if (isPublic(type) && (!module.isNamed() || module.isExported(type.getPackageName()))) {
                    result.add(type);
                }
            }
        }
        return result;
    }

    /// {@return whether `type` and every class enclosing it are public}
    private static boolean isPublic(Class<?> type) {
        for (var current = type; current != null; current = current.getEnclosingClass()) {
            if (!Modifier.isPublic(current.getModifiers())) {
                return false;
            }
        }
        return !type.isAnonymousClass() && !type.isSynthetic();
    }

    @Test
    @DisplayName("no exported type has a static method named like one of its instance methods")
    void noStaticInstanceNameClash() throws Exception {
        var types = exportedTypes();
        assertTrue(types.size() > 100, "the exported types were found: " + types.size());
        var offenders = new TreeSet<String>();
        for (var type : types) {
            var instanceNames = new HashSet<String>();
            for (Method method : type.getMethods()) {
                if (!Modifier.isStatic(method.getModifiers())) {
                    instanceNames.add(method.getName());
                }
            }
            for (var method : type.getDeclaredMethods()) {
                var modifiers = method.getModifiers();
                if (Modifier.isPublic(modifiers) && Modifier.isStatic(modifiers) && !method.isSynthetic()
                        && instanceNames.contains(method.getName())) {
                    offenders.add(type.getName() + "." + method.getName());
                }
            }
        }
        assertEquals(new TreeSet<String>(), offenders, "static methods named like an instance method");
    }
}
