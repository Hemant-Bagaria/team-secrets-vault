package com.vault.service.secret;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.vault.exception.VaultException;
import org.junit.jupiter.api.Test;

class SecretInputRulesTest {

    @Test
    void acceptsANormalName() {
        assertDoesNotThrow(() -> SecretInputRules.checkName("Production DB password"));
    }

    @Test
    void rejectsAnEmptyName() {
        assertThrows(VaultException.class, () -> SecretInputRules.checkName(""));
    }

    @Test
    void rejectsANameLongerThan100Characters() {
        assertThrows(VaultException.class, () -> SecretInputRules.checkName("n".repeat(101)));
    }

    @Test
    void rejectsAnEmptyValue() {
        assertThrows(VaultException.class, () -> SecretInputRules.checkValue(""));
    }

    @Test
    void rejectsAValueMadeOnlyOfSpaces() {
        assertThrows(VaultException.class, () -> SecretInputRules.checkValue("   "));
    }
}
