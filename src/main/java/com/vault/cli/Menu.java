package com.vault.cli;

import com.vault.exception.VaultException;
import java.util.ArrayList;
import java.util.List;

public class Menu {
    private static final int EXIT_CHOICE = 0;
    private static final System.Logger LOGGER = System.getLogger(Menu.class.getName());

    private record Option(String label, Runnable action) { }

    private final String title;
    private final String exitLabel;
    private final List<Option> options = new ArrayList<>();
    private boolean closedByOption;

    public Menu(String title, String exitLabel) {
        this.title = title;
        this.exitLabel = exitLabel;
    }

    public Menu addOption(String label, Runnable action) {
        options.add(new Option(label, action));
        return this;
    }

    /** Called from inside an option to end the menu. */
    public void close() {
        closedByOption = true;
    }

    /** Returns true when an option closed the menu, false when the user chose to leave. */
    public boolean run(ConsoleIO io) {
        closedByOption = false;
        while (!closedByOption) {
            int choice = askChoice(io);
            if (choice == EXIT_CHOICE) {
                return false;
            }
            runOption(io, options.get(choice - 1));
        }
        return true;
    }

    private int askChoice(ConsoleIO io) {
        showOptions(io);
        return io.readChoice("Select", EXIT_CHOICE, options.size());
    }

    private void showOptions(ConsoleIO io) {
        io.header(title);
        for (int i = 0; i < options.size(); i++) {
            io.info((i + 1) + ". " + options.get(i).label());
        }
        io.info(EXIT_CHOICE + ". " + exitLabel);
    }

    private void runOption(ConsoleIO io, Option option) {
        try {
            option.action().run();
        } catch (InputClosedException inputClosed) {
            throw inputClosed;
        } catch (VaultException ruleViolation) {
            io.error(ruleViolation.getMessage());
        } catch (RuntimeException failure) {
            LOGGER.log(System.Logger.Level.ERROR, "Menu action failed: {0}", failure.getClass().getName());
            io.error("An unexpected error occurred. Please try another action.");
        }
    }
}
