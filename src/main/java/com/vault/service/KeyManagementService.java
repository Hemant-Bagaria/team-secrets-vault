package com.vault.service;

import javax.crypto.SecretKey;

public interface KeyManagementService {
    byte[] newSalt();

    SecretKey deriveWrappingKey(String passphrase, byte[] salt);

    String newRecoveryKey();
}
