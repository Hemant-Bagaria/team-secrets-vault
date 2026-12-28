package com.vault.cli;

import com.vault.exception.VaultException;
import java.io.Console;
import java.io.InputStream;
import java.io.PrintStream;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Scanner;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ConsoleIO {
    private static final Pattern UNSAFE_TERMINAL_CHARACTERS = Pattern.compile("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}\\\\]");
    private final Scanner input;
    private final PrintStream output;
    private final Console console;

    public ConsoleIO() {
        this(System.in, System.out, System.console());
    }

    public ConsoleIO(InputStream in, PrintStream out) {
        this(in, out, null);
    }

    private ConsoleIO(InputStream in, PrintStream out, Console console) {
        this.input = new Scanner(in);
        this.output = out;
        this.console = console;
    }

    public void info(String message) {
        output.println(message);
    }

    public void blank() {
        output.println();
    }

    public void error(String message) {
        output.println("[!] " + message);
    }

    public void header(String title) {
        blank();
        output.println("=== " + title + " ===");
    }

    public String readLine(String prompt) {
        return readRawLine(prompt).trim();
    }

    private String readRawLine(String prompt) {
        if (console != null) {
            String line = console.readLine("%s: ", prompt);
            if (line == null) {
                throw new InputClosedException();
            }
            return line;
        }
        output.print(prompt + ": ");
        if (!input.hasNextLine()) {
            throw new InputClosedException();
        }
        return input.nextLine();
    }

    /** Hides the typing when a real terminal is available; IDE consoles fall back to plain input. */
    public String readSecret(String prompt) {
        if (console == null) {
            return readRawLine(prompt);
        }
        char[] typed = console.readPassword("%s: ", prompt);
        if (typed == null) {
            throw new InputClosedException();
        }
        try {
            return new String(typed);
        } finally {
            Arrays.fill(typed, '\0');
        }
    }

    public void showSecretTemporarily(Supplier<String> reveal) {
        if (!supportsAlternateScreen()) {
            throw new VaultException("Revealing secrets requires a terminal with alternate-screen support.");
        }
        if (!confirm("Show the secret until you press Enter?")) {
            return;
        }
        console.writer().print("\u001b[?1049h");
        console.writer().flush();
        try {
            String value = reveal.get();
            String displayValue = UNSAFE_TERMINAL_CHARACTERS.matcher(value).replaceAll(match ->
                    Matcher.quoteReplacement(String.format("\\u{%X}", match.group().codePointAt(0))));
            console.writer().println("Value: " + displayValue);
            readLine("Press Enter to hide the secret");
        } finally {
            console.writer().print("\u001b[2J\u001b[H\u001b[?1049l");
            console.writer().flush();
        }
    }

    private boolean supportsAlternateScreen() {
        String term = System.getenv("TERM");
        return console != null && (System.getenv("WT_SESSION") != null
                || (term != null && (term.startsWith("xterm") || term.startsWith("screen")
                || term.startsWith("tmux") || term.startsWith("rxvt"))));
    }

    public int readChoice(String prompt, int lowest, int highest) {
        while (true) {
            OptionalInt number = parseInteger(readLine(prompt));
            if (number.isPresent() && isBetween(number.getAsInt(), lowest, highest)) {
                return number.getAsInt();
            }
            error("Please enter a number between " + lowest + " and " + highest + ".");
        }
    }

    public boolean confirm(String question) {
        while (true) {
            String answer = readLine(question + " (y/n)").toLowerCase();
            if (answer.equals("y") || answer.equals("yes")) {
                return true;
            }
            if (answer.equals("n") || answer.equals("no")) {
                return false;
            }
            error("Please answer y or n.");
        }
    }

    public Optional<LocalDate> readOptionalDate(String label) {
        while (true) {
            String text = readLine(label + " (yyyy-MM-dd, blank for none)");
            if (text.isEmpty()) {
                return Optional.empty();
            }
            Optional<LocalDate> date = parseDate(text);
            if (date.isPresent()) {
                return date;
            }
            error("Invalid date. Use the format yyyy-MM-dd, for example 2027-03-31.");
        }
    }

    private boolean isBetween(int number, int lowest, int highest) {
        return number >= lowest && number <= highest;
    }

    private OptionalInt parseInteger(String text) {
        try {
            return OptionalInt.of(Integer.parseInt(text));
        } catch (NumberFormatException notANumber) {
            return OptionalInt.empty();
        }
    }

    private Optional<LocalDate> parseDate(String text) {
        try {
            return Optional.of(LocalDate.parse(text));
        } catch (DateTimeParseException notADate) {
            return Optional.empty();
        }
    }
}
