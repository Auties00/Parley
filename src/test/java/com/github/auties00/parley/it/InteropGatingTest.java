package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The gating of the browser scenarios: a required run (the CI browser jobs) must fail, not skip, when a browser
/// stops offering what it is expected to, so the scenarios ask the browser at runtime only through
/// [InteropRequirement]; a plain assumption is left only for a fixed property of a [Browser].
@DisplayName("interop gating")
class InteropGatingTest {
    /// A plain JUnit assumption call.
    private static final Pattern ASSUMPTION = Pattern.compile("\\bassume(?:True|False)\\(([^;]*)\\);", Pattern.DOTALL);
    /// A condition made only of fixed browser properties, negations, `||` and `&&` and parameters of the scenario.
    private static final Pattern FIXED_CONDITION = Pattern.compile("[!\\w\\s|&()]*browser\\(\\)\\.(?:forcesDtlsVersion|hasH264|fakeDevices)\\(\\)[^,]*,.*", Pattern.DOTALL);

    @Test
    @DisplayName("the browser scenarios check a runtime capability only through InteropRequirement")
    void noPlainAssumptionOnRuntimeCapabilities() throws IOException {
        var source = Files.readString(Path.of("src", "test", "java", "com", "github", "auties00", "parley", "it",
                "BrowserInterop.java"));
        var plain = new ArrayList<String>();
        var matcher = ASSUMPTION.matcher(source);
        while (matcher.find()) {
            if (!FIXED_CONDITION.matcher(matcher.group(1)).matches()) {
                plain.add(matcher.group().replaceAll("\\s+", " "));
            }
        }
        assertEquals(List.of(), plain, "assumptions a browser update could turn into a silent skip");
    }

    @Test
    @DisplayName("an unmet condition fails a required scenario and skips any other")
    void require() {
        assertThrows(AssertionError.class, () -> InteropRequirement.require(true, false, "expected"));
        assertThrows(TestAbortedException.class, () -> InteropRequirement.require(false, false, "not expected"));
        assertDoesNotThrow(() -> InteropRequirement.require(true, true, "met"));
    }
}
