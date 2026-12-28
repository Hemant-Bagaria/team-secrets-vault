package com.vault.service;

import javax.crypto.SecretKey;

public interface EncryptionService {
    SecretKey newSecretKey();

    String encrypt(String plainText, SecretKey key);

    String decrypt(String encryptedText, SecretKey key);

    String wrapKey(SecretKey keyToProtect, SecretKey wrappingKey);

    SecretKey unwrapKey(String wrappedKey, SecretKey wrappingKey);
}
