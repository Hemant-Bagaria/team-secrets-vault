package com.vault.service.auth;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.vault.exception.VaultException;
import org.junit.jupiter.api.Test;

class PasswordStrengthRuleTest {

    @Test
    void acceptsALongPasswordWithLettersAndDigits() {
        assertDoesNotThrow(() -> PasswordStrengthRule.check("Correct-Horse-9"));
    }

    @Test
    void rejectsAPasswordThatIsTooShort() {
        assertThrows(VaultException.class, () -> PasswordStrengthRule.check("Ab1"));
    }

    @Test
    void rejectsAPasswordWithoutADigit() {
        assertThrows(VaultException.class, () -> PasswordStrengthRule.check("OnlyLettersHere"));
    }

    @Test
    void rejectsAPasswordWithoutALetter() {
        assertThrows(VaultException.class, () -> PasswordStrengthRule.check("1234567890"));
    }
}
