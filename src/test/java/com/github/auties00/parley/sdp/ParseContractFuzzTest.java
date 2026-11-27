package com.github.auties00.parley.sdp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.H264ProfileLevelId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Optional;
import java.util.Random;
import java.util.function.Function;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Checks the library-wide parse naming rule: a static `parse` returns the value and throws
/// [IllegalArgumentException] on bad input, and `tryParse` is its [Optional] form, on random and mutated input.
@DisplayName("parse throws and tryParse returns an optional")
class ParseContractFuzzTest {
    /// The tokens random values are built from: valid pieces of each grammar plus separators and junk.
    private static final String[] TOKENS = {"-", "0", "1", "-1", "42", "3724394400", "IN", "IP4", "IP6", "127.0.0.1",
            "jdoe", "AS", "TIAS", "CT", "RR", ":", " ", "  ", "\t", "x", "42e01f", "4d001f", "640c1f", "f4001f",
            "42f00b", "zz", "9223372036854775808", ""};

    /// {@return a random value of up to eight tokens}
    private static String randomValue(Random random) {
        var builder = new StringBuilder();
        var count = random.nextInt(9);
        for (var i = 0; i < count; i++) {
            builder.append(TOKENS[random.nextInt(TOKENS.length)]);
            if (random.nextInt(3) != 0) {
                builder.append(random.nextBoolean() ? ' ' : ':');
            }
        }
        if (random.nextInt(4) == 0 && !builder.isEmpty()) {
            builder.setCharAt(random.nextInt(builder.length()), (char) (32 + random.nextInt(95)));
        }
        return builder.toString();
    }

    /// Fails unless `parse` either returns the value `tryParse` holds or throws [IllegalArgumentException] when
    /// `tryParse` is empty.
    private static <T> void agree(String name, String value, Function<String, T> parse,
                                  Function<String, Optional<T>> tryParse) {
        var optional = tryParse.apply(value);
        try {
            var parsed = parse.apply(value);
            assertEquals(Optional.of(parsed), optional, name + " disagrees on '" + value + "'");
        } catch (IllegalArgumentException exception) {
            assertTrue(optional.isEmpty(), name + ".tryParse accepted '" + value + "' that parse rejects");
        } catch (RuntimeException exception) {
            fail(name + ".parse threw " + exception + " on '" + value + "'");
        }
    }

    @Test
    @DisplayName("Origin, Bandwidth and H264ProfileLevelId agree between parse and tryParse on random input")
    void randomInput() {
        var random = FuzzInputs.random(0x5EED_23_05L);
        var iterations = FuzzInputs.iterations(20_000);
        var accepted = new int[3];
        for (var i = 0; i < iterations; i++) {
            var value = randomValue(random);
            agree("Origin", value, Origin::parse, Origin::tryParse);
            agree("Bandwidth", value, Bandwidth::parse, Bandwidth::tryParse);
            agree("H264ProfileLevelId", value, H264ProfileLevelId::parse, H264ProfileLevelId::tryParse);
            accepted[0] += Origin.tryParse(value).isPresent() ? 1 : 0;
            accepted[1] += Bandwidth.tryParse(value).isPresent() ? 1 : 0;
            accepted[2] += H264ProfileLevelId.tryParse(value).isPresent() ? 1 : 0;
        }
        for (var count : accepted) {
            assertTrue(count > 0, "the generator never produced an accepted value");
        }
    }

    @Test
    @DisplayName("no public static parse in the library returns an Optional")
    void noOptionalParse() throws IOException {
        var pattern = Pattern.compile("public static Optional<[^>]+> parse\\(");
        var offenders = new ArrayList<String>();
        try (var files = Files.walk(Path.of("src", "main", "java"))) {
            for (var file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                if (pattern.matcher(Files.readString(file)).find()) {
                    offenders.add(file.getFileName().toString());
                }
            }
        }
        assertEquals(java.util.List.of(), offenders);
    }
}
