package com.vault.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class ConsoleIOTest {
    @Test
    void readSecretPreservesWhitespaceWhileOrdinaryInputIsTrimmed() {
        String typed = "  a password with spaces  ";
        TestConsole console = new TestConsole(typed, typed);

        assertEquals(typed, console.io().readSecret("Secret"));
        assertEquals(typed.trim(), console.io().readLine("Name"));
    }


    @Test
    void readChoiceReturnsTheTypedNumber() {
        TestConsole console = new TestConsole("2");

        assertEquals(2, console.io().readChoice("Select", 0, 3));
    }

    @Test
    void readChoiceAsksAgainWhenInputIsNotANumber() {
        TestConsole console = new TestConsole("abc", "1");

        assertEquals(1, console.io().readChoice("Select", 0, 3));
    }

    @Test
    void readChoiceAsksAgainWhenNumberIsOutOfRange() {
        TestConsole console = new TestConsole("9", "3");

        assertEquals(3, console.io().readChoice("Select", 0, 3));
    }

    @Test
    void readChoiceExplainsTheAllowedRangeAfterBadInput() {
        TestConsole console = new TestConsole("9", "3");

        console.io().readChoice("Select", 0, 3);

        assertTrue(console.shownText().contains("Please enter a number between 0 and 3."));
    }

    @Test
    void confirmReturnsTrueForYes() {
        TestConsole console = new TestConsole("y");

        assertTrue(console.io().confirm("Sure?"));
    }

    @Test
    void confirmReturnsFalseForNo() {
        TestConsole console = new TestConsole("No");

        assertFalse(console.io().confirm("Sure?"));
    }

    @Test
    void confirmAsksAgainForAnyOtherAnswer() {
        TestConsole console = new TestConsole("maybe", "y");

        assertTrue(console.io().confirm("Sure?"));
    }

    @Test
    void readOptionalDateReturnsEmptyForBlankInput() {
        TestConsole console = new TestConsole("");

        assertEquals(Optional.empty(), console.io().readOptionalDate("Expiry"));
    }

    @Test
    void readOptionalDateParsesAValidDate() {
        TestConsole console = new TestConsole("2027-03-31");

        assertEquals(Optional.of(LocalDate.of(2027, 3, 31)), console.io().readOptionalDate("Expiry"));
    }

    @Test
    void readOptionalDateAsksAgainForAnInvalidDate() {
        TestConsole console = new TestConsole("31/03/2027", "2027-03-31");

        assertEquals(Optional.of(LocalDate.of(2027, 3, 31)), console.io().readOptionalDate("Expiry"));
    }

    @Test
    void readLineThrowsWhenInputHasEnded() {
        TestConsole console = new TestConsole();

        assertThrows(InputClosedException.class, () -> console.io().readLine("Name"));
    }

    @Test
    void readSecretReadsPlainInputWhenNoTerminalIsAttached() {
        TestConsole console = new TestConsole("s3cret");

        assertEquals("s3cret", console.io().readSecret("Value"));
    }
}
