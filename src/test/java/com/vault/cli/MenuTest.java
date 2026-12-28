package com.vault.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class MenuTest {

    @Test
    void runsTheChosenOption() {
        AtomicInteger timesRun = new AtomicInteger();
        Menu menu = new Menu("Test", "Back").addOption("Count", timesRun::incrementAndGet);
        TestConsole console = new TestConsole("1", "0");

        menu.run(console.io());

        assertEquals(1, timesRun.get());
    }

    @Test
    void returnsFalseWhenTheUserChoosesToLeave() {
        Menu menu = new Menu("Test", "Back").addOption("Nothing", () -> { });
        TestConsole console = new TestConsole("0");

        assertFalse(menu.run(console.io()));
    }

    @Test
    void returnsTrueWhenAnOptionClosesTheMenu() {
        Menu menu = new Menu("Test", "Back");
        menu.addOption("Close", menu::close);
        TestConsole console = new TestConsole("1");

        assertTrue(menu.run(console.io()));
    }

    @Test
    void showsTheMessageOfARuleViolation() {
        Menu menu = new Menu("Test", "Back").addOption("Break", () -> {
            throw new VaultException("You cannot do that.");
        });
        TestConsole console = new TestConsole("1", "0");

        menu.run(console.io());

        assertTrue(console.shownText().contains("[!] You cannot do that."));
    }

    @Test
    void keepsRunningAfterARuleViolation() {
        AtomicInteger timesRun = new AtomicInteger();
        Menu menu = new Menu("Test", "Back")
                .addOption("Break", () -> {
                    throw new VaultException("You cannot do that.");
                })
                .addOption("Count", timesRun::incrementAndGet);
        TestConsole console = new TestConsole("1", "2", "0");

        menu.run(console.io());

        assertEquals(1, timesRun.get());
    }

    @Test
    void keepsRunningAfterAnUnexpectedFailure() {
        AtomicInteger timesRun = new AtomicInteger();
        Menu menu = new Menu("Test", "Back")
                .addOption("Break", () -> { throw new IllegalStateException("Internal detail"); })
                .addOption("Count", timesRun::incrementAndGet);
        TestConsole console = new TestConsole("1", "2", "0");

        menu.run(console.io());

        assertEquals(1, timesRun.get());
        assertTrue(console.shownText().contains("An unexpected error occurred."));
        assertFalse(console.shownText().contains("Internal detail"));
    }

    @Test
    void propagatesClosedInputFromAnOption() {
        TestConsole console = new TestConsole("1");
        Menu menu = new Menu("Test", "Back").addOption("Read", () -> console.io().readLine("Value"));

        assertThrows(InputClosedException.class, () -> menu.run(console.io()));
        assertFalse(console.shownText().contains("An unexpected error occurred."));
    }

    @Test
    void listsOptionsInOrderWithTheExitLabelLast() {
        Menu menu = new Menu("Test", "Logout")
                .addOption("First", () -> { })
                .addOption("Second", () -> { });
        TestConsole console = new TestConsole("0");

        menu.run(console.io());

        String lineBreak = System.lineSeparator();
        String expectedListing = "1. First" + lineBreak + "2. Second" + lineBreak + "0. Logout";
        assertTrue(console.shownText().contains(expectedListing));
    }
}
