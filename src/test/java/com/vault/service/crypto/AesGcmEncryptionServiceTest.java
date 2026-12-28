package com.vault.service.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.vault.exception.EncryptionException;
import com.vault.exception.VaultException;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class AesGcmEncryptionServiceTest {
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final SecretKey key = encryption.newSecretKey();

    @Test
    void newSecretKeyIsA256BitAesKey() {
        assertEquals("AES", key.getAlgorithm());
        assertEquals(32, key.getEncoded().length);
    }

    @Test
    void newSecretKeyIsDifferentEachTime() {
        assertFalse(Arrays.equals(key.getEncoded(), encryption.newSecretKey().getEncoded()));
    }

    @Test
    void decryptReturnsTheOriginalText() {
        String encrypted = encryption.encrypt("db-password-123", key);

        assertEquals("db-password-123", encryption.decrypt(encrypted, key));
    }

    @Test
    void encryptAndDecryptRequireTextAndAKey() {
        String encrypted = encryption.encrypt("value", key);

        assertThrows(VaultException.class, () -> encryption.encrypt(null, key));
        assertThrows(VaultException.class, () -> encryption.encrypt("value", null));
        assertThrows(VaultException.class, () -> encryption.decrypt(null, key));
        assertThrows(VaultException.class, () -> encryption.decrypt(encrypted, null));
    }

    @Test
    void decryptReturnsTheOriginalTextWithNonAsciiCharacters() {
        String encrypted = encryption.encrypt("pässwörd ✓", key);

        assertEquals("pässwörd ✓", encryption.decrypt(encrypted, key));
    }

    @Test
    void decryptReturnsTheOriginalEmptyText() {
        String encrypted = encryption.encrypt("", key);

        assertEquals("", encryption.decrypt(encrypted, key));
    }

    @Test
    void encryptedTextDoesNotShowThePlainText() {
        String encrypted = encryption.encrypt("db-password-123", key);

        assertFalse(encrypted.contains("db-password-123"));
    }

    @Test
    void encryptingTheSameTextTwiceGivesDifferentResults() {
        assertNotEquals(encryption.encrypt("same", key), encryption.encrypt("same", key));
    }

    @Test
    void decryptFailsWithTheWrongKey() {
        String encrypted = encryption.encrypt("secret", key);

        assertThrows(EncryptionException.class, () -> encryption.decrypt(encrypted, encryption.newSecretKey()));
    }

    @Test
    void decryptFailsWhenTheEncryptedTextWasChanged() {
        String tampered = changeFirstCipherByte(encryption.encrypt("secret", key));

        assertThrows(EncryptionException.class, () -> encryption.decrypt(tampered, key));
    }

    @Test
    void decryptFailsWhenTheTextIsNotBase64() {
        assertThrows(EncryptionException.class, () -> encryption.decrypt("not base64 !!", key));
    }

    @Test
    void decryptFailsWhenTheTextIsTooShortToBeEncryptedData() {
        String tooShort = Base64.getEncoder().encodeToString(new byte[] {1, 2, 3});

        assertThrows(EncryptionException.class, () -> encryption.decrypt(tooShort, key));
    }

    @Test
    void unwrapKeyReturnsTheOriginalKey() {
        SecretKey keyToProtect = encryption.newSecretKey();
        String wrapped = encryption.wrapKey(keyToProtect, key);

        assertArrayEquals(keyToProtect.getEncoded(), encryption.unwrapKey(wrapped, key).getEncoded());
    }

    @Test
    void unwrapKeyFailsWithTheWrongWrappingKey() {
        String wrapped = encryption.wrapKey(encryption.newSecretKey(), key);

        assertThrows(EncryptionException.class, () -> encryption.unwrapKey(wrapped, encryption.newSecretKey()));
    }

    private String changeFirstCipherByte(String encrypted) {
        int firstCipherByte = 12;
        byte[] bytes = Base64.getDecoder().decode(encrypted);
        bytes[firstCipherByte] ^= 1;
        return Base64.getEncoder().encodeToString(bytes);
    }
}
