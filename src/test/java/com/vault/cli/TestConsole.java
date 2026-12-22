package com.vault.cli;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

final class TestConsole {
    private final ByteArrayOutputStream capturedOutput = new ByteArrayOutputStream();
    private final ConsoleIO io;

    TestConsole(String... typedLines) {
        String typedText = typedLines.length == 0 ? "" : String.join("\n", typedLines) + "\n";
        io = new ConsoleIO(new ByteArrayInputStream(typedText.getBytes(UTF_8)),
                new PrintStream(capturedOutput, true, UTF_8));
    }

    ConsoleIO io() {
        return io;
    }

    String shownText() {
        return capturedOutput.toString(UTF_8);
    }
}
