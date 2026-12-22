package com.vault.cli;

import java.io.Console;
import java.io.InputStream;
import java.io.PrintStream;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Scanner;

public class ConsoleIO {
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
        output.print(prompt + ": ");
        if (!input.hasNextLine()) {
            throw new InputClosedException();
        }
        return input.nextLine().trim();
    }

    /** Hides the typing when a real terminal is available; IDE consoles fall back to plain input. */
    public String readSecret(String prompt) {
        if (console == null) {
            return readLine(prompt);
        }
        char[] typed = console.readPassword("%s: ", prompt);
        if (typed == null) {
            throw new InputClosedException();
        }
        return new String(typed);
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
