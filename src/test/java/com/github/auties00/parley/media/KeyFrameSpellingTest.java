package com.github.auties00.parley.media;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.module.ModuleDescriptor;
import java.lang.reflect.Modifier;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the exported API spells key frames the W3C way (`KeyFrame`, `keyFrame`) in every package, so a call
/// that passes one value from one package to another never mixes the two spellings.
@DisplayName("key frame spelling")
class KeyFrameSpellingTest {
    @Test
    @DisplayName("names every exported type, method, field and record component with the KeyFrame spelling")
    void exportedNames() throws IOException, ClassNotFoundException, URISyntaxException {
        var root = Path.of(EncodedFrame.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        ModuleDescriptor descriptor;
        try (var input = Files.newInputStream(root.resolve("module-info.class"))) {
            descriptor = ModuleDescriptor.read(input);
        }
        var exported = descriptor.exports().stream().filter(export -> !export.isQualified())
                .map(ModuleDescriptor.Exports::source).collect(Collectors.toSet());
        var offending = new ArrayList<String>();
        var checked = 0;
        List<Path> classes;
        try (var files = Files.walk(root)) {
            classes = files.filter(file -> file.toString().endsWith(".class")).toList();
        }
        for (var file : classes) {
            var relative = root.relativize(file).toString().replace(java.io.File.separatorChar, '/');
            if (relative.equals("module-info.class") || relative.endsWith("package-info.class")) {
                continue;
            }
            var name = relative.substring(0, relative.length() - ".class".length()).replace('/', '.');
            var packageName = name.substring(0, name.lastIndexOf('.'));
            if (!exported.contains(packageName)) {
                continue;
            }
            var type = Class.forName(name, false, EncodedFrame.class.getClassLoader());
            if (!Modifier.isPublic(type.getModifiers()) || type.isSynthetic() || type.isAnonymousClass()) {
                continue;
            }
            checked++;
            check(type.getName(), offending);
            for (var method : type.getDeclaredMethods()) {
                if ((method.getModifiers() & (Modifier.PUBLIC | Modifier.PROTECTED)) != 0 && !method.isSynthetic()) {
                    check(type.getName() + "#" + method.getName(), offending);
                }
            }
            for (var field : type.getDeclaredFields()) {
                if ((field.getModifiers() & (Modifier.PUBLIC | Modifier.PROTECTED)) != 0) {
                    check(type.getName() + "#" + field.getName(), offending);
                }
            }
            if (type.isRecord()) {
                for (var component : type.getRecordComponents()) {
                    check(type.getName() + "#" + component.getName(), offending);
                }
            }
        }
        assertTrue(checked > 100, "only " + checked + " exported types were found");
        assertEquals(Set.of(), Set.copyOf(offending));
    }

    /// Adds `name` to `offending` when it spells key frame as one word.
    private static void check(String name, ArrayList<String> offending) {
        var simple = name.substring(name.lastIndexOf('.') + 1);
        if (simple.contains("keyframe") || simple.contains("Keyframe") || simple.contains("KEYFRAME")) {
            offending.add(name);
        }
    }
}
