package com.github.auties00.parley.it;

import com.github.auties00.parley.peer.PeerConnection;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Executable;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The API takes no `Optional` parameter: an absent value is an overload, a factory or a wither, and only the
/// canonical constructor of a record, whose components may be optional, takes one.
@DisplayName("Optional parameters")
class OptionalParametersTest {
    /// The optional types.
    private static final Set<Class<?>> OPTIONALS = Set.of(Optional.class, OptionalInt.class, OptionalLong.class,
            OptionalDouble.class);

    /// {@return every public type of the library, read from the directory its classes were compiled to}
    private static List<Class<?>> publicTypes() throws IOException, URISyntaxException, ClassNotFoundException {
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
                if (isPublic(type)) {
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

    /// {@return whether `executable` is the canonical constructor of a record}
    private static boolean isCanonical(Class<?> type, Executable executable) {
        return type.isRecord() && Arrays.equals(executable.getParameterTypes(),
                Arrays.stream(type.getRecordComponents()).map(RecordComponent::getType).toArray(Class<?>[]::new));
    }

    @Test
    @DisplayName("no public constructor but a record's canonical one, and no public method, takes an Optional")
    void noOptionalParameters() throws Exception {
        var offenders = new ArrayList<String>();
        for (var type : publicTypes()) {
            var executables = new ArrayList<Executable>();
            executables.addAll(Arrays.asList(type.getDeclaredConstructors()));
            executables.addAll(Arrays.asList(type.getDeclaredMethods()));
            for (var executable : executables) {
                if (!Modifier.isPublic(executable.getModifiers()) || executable.isSynthetic()
                        || isCanonical(type, executable)) {
                    continue;
                }
                if (Arrays.stream(executable.getParameterTypes()).anyMatch(OPTIONALS::contains)) {
                    offenders.add(executable.toGenericString());
                }
            }
        }
        assertEquals(List.of(), offenders);
    }
}
