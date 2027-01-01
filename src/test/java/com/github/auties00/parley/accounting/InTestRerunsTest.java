package com.github.auties00.parley.accounting;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("The record of reruns inside a test")
class InTestRerunsTest {
    @TempDir
    Path directory;

    @Test
    @DisplayName("appends one four-field row per rerun, each field on one line, to a file of this JVM")
    void appendsRows() throws Exception {
        InTestReruns.record(directory, InTestRerunsTest.class, "appendsRows", "[1] VP8\tcase", "first\r\nline");
        InTestReruns.record(directory, InTestRerunsTest.class, "appendsRows", "", "second");
        var file = directory.resolve("reruns-" + ProcessHandle.current().pid() + ".reruns");
        assertEquals(List.of(
                InTestRerunsTest.class.getName() + "\tappendsRows\t[1] VP8 case\tfirst line",
                InTestRerunsTest.class.getName() + "\tappendsRows\t-\tsecond"),
                Files.readAllLines(file, StandardCharsets.UTF_8));
    }
}
