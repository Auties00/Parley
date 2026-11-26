package com.github.auties00.parley.payload;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.lang.module.ModuleDescriptor;
import java.lang.reflect.Executable;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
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
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// Checks the absence conventions of the public API over every public type of the packages the module exports to
/// everyone, read from the compiled main classes: no method or constructor takes an optional (record constructors
/// excepted, whose parameters are components, which may be optional), and nothing returns an `Optional` of a boxed
/// number.
@DisplayName("public API optional conventions")
class ApiOptionalConventionsTest {
    private static final Set<Class<?>> OPTIONALS = Set.of(Optional.class, OptionalInt.class, OptionalLong.class,
            OptionalDouble.class);

    private static final Set<Class<?>> BOXED_NUMBERS = Set.of(Integer.class, Long.class, Double.class, Short.class,
            Byte.class, Float.class);

    @Test
    @DisplayName("takes no optional parameter and returns no optional of a boxed number")
    void conventions() throws IOException, URISyntaxException, ClassNotFoundException {
        var classes = Path.of(DtmfToneSequence.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        Set<String> exported;
        try (InputStream in = Files.newInputStream(classes.resolve("module-info.class"))) {
            exported = ModuleDescriptor.read(in).exports().stream()
                    .filter(export -> !export.isQualified())
                    .map(ModuleDescriptor.Exports::source)
                    .collect(Collectors.toSet());
        }
        assertFalse(exported.isEmpty());
        var names = new ArrayList<String>();
        try (var files = Files.walk(classes)) {
            files.filter(file -> file.toString().endsWith(".class"))
                    .map(file -> classes.relativize(file).toString().replace('\\', '/'))
                    .filter(name -> !name.equals("module-info.class"))
                    .map(name -> name.substring(0, name.length() - ".class".length()).replace('/', '.'))
                    .forEach(names::add);
        }
        var violations = new ArrayList<String>();
        var loader = DtmfToneSequence.class.getClassLoader();
        for (var name : names) {
            var type = Class.forName(name, false, loader);
            if (!exported.contains(type.getPackageName()) || !isPublicApi(type)) {
                continue;
            }
            var members = new ArrayList<Executable>();
            members.addAll(Arrays.asList(type.getDeclaredMethods()));
            members.addAll(Arrays.asList(type.getDeclaredConstructors()));
            for (var member : members) {
                var modifiers = member.getModifiers();
                if (member.isSynthetic() || !(Modifier.isPublic(modifiers) || Modifier.isProtected(modifiers))
                        || type.isRecord() && member instanceof java.lang.reflect.Constructor<?>) {
                    continue;
                }
                for (var parameter : member.getParameterTypes()) {
                    if (OPTIONALS.contains(parameter)) {
                        violations.add(member.toGenericString() + " takes an optional");
                    }
                }
                if (member instanceof java.lang.reflect.Method method
                        && method.getGenericReturnType() instanceof ParameterizedType returned
                        && returned.getRawType() == Optional.class
                        && BOXED_NUMBERS.contains(returned.getActualTypeArguments()[0])) {
                    violations.add(member.toGenericString() + " returns an optional of a boxed number");
                }
            }
        }
        assertEquals(List.of(), violations);
    }

    /// {@return whether a type and every type enclosing it are public}
    private static boolean isPublicApi(Class<?> type) {
        for (var current = type; current != null; current = current.getDeclaringClass()) {
            if (!Modifier.isPublic(current.getModifiers()) || current.isAnonymousClass() || current.isLocalClass()) {
                return false;
            }
        }
        return true;
    }
}
