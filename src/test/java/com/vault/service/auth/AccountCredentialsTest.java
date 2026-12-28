package com.vault.service.auth;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.model.StoredCredentials;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.Pbkdf2KeyManagementService;
import java.util.Base64;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class AccountCredentialsTest {
    private static final String PASSWORD = "Correct-Horse-9";

    private final AccountCredentials credentials = FastCrypto.accountCredentials();
    private final Pbkdf2KeyManagementService keys = FastCrypto.keyManagement();

    @Test
    void storedPasswordHashMatchesTheMasterPassword() {
        StoredCredentials stored = credentials.create(PASSWORD).stored();

        assertTrue(credentials.matches(PASSWORD, stored));
    }

    @Test
    void storedPasswordHashDoesNotMatchAnotherPassword() {
        StoredCredentials stored = credentials.create(PASSWORD).stored();

        assertFalse(credentials.matches("Another-Pass-1", stored));
    }

    @Test
    void storedDataDoesNotContainThePassword() {
        StoredCredentials stored = credentials.create(PASSWORD).stored();

        String everythingStored = stored.passwordHash() + stored.keyMaterial() + stored.recoveryData();
        assertFalse(everythingStored.contains(PASSWORD));
    }

    @Test
    void keyMaterialIsA16ByteSalt() {
        StoredCredentials stored = credentials.create(PASSWORD).stored();

        assertEquals(16, Base64.getDecoder().decode(stored.keyMaterial()).length);
    }

    @Test
    void recoveryKeyHasTheReadableFormat() {
        String readableGroups = "([A-HJ-NP-Z2-9]{5}-){4}[A-HJ-NP-Z2-9]{5}";

        assertTrue(credentials.create(PASSWORD).recoveryKey().matches(readableGroups));
    }

    @Test
    void recoveryKeyCanRebuildTheMasterKey() {
        NewCredentials created = credentials.create(PASSWORD);

        SecretKey recoveredKey = recoverMasterKey(created);

        SecretKey masterKey = keys.deriveWrappingKey(PASSWORD, saltOf(created.stored().keyMaterial()));
        assertArrayEquals(masterKey.getEncoded(), recoveredKey.getEncoded());
    }

    @Test
    void createGivesADifferentRecoveryKeyEachTime() {
        assertNotEquals(credentials.create(PASSWORD).recoveryKey(), credentials.create(PASSWORD).recoveryKey());
    }

    private SecretKey recoverMasterKey(NewCredentials created) {
        String[] saltAndLockedKey = created.stored().recoveryData().split("\\$");
        SecretKey recoveryWrappingKey = keys.deriveWrappingKey(created.recoveryKey(), saltOf(saltAndLockedKey[0]));
        return new AesGcmEncryptionService().unwrapKey(saltAndLockedKey[1], recoveryWrappingKey);
    }

    private byte[] saltOf(String base64Salt) {
        return Base64.getDecoder().decode(base64Salt);
    }
}
