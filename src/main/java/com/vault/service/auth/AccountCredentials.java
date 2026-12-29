package com.vault.service.auth;

import com.vault.exception.VaultException;
import com.vault.model.StoredCredentials;
import com.vault.service.AsymmetricKeyService;
import com.vault.service.EncryptionService;
import com.vault.service.KeyManagementService;
import com.vault.service.PasswordHasher;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.regex.Pattern;
import javax.crypto.SecretKey;

public class AccountCredentials {
    private static final String RECOVERY_DATA_SEPARATOR = "$";

    private final PasswordHasher hasher;
    private final KeyManagementService keys;
    private final EncryptionService encryption;
    private final String unknownAccountHash;
    private final AsymmetricKeyService asymmetricKeys;

    public AccountCredentials(PasswordHasher hasher, KeyManagementService keys, EncryptionService encryption,
                              AsymmetricKeyService asymmetricKeys) {
        this.hasher = hasher;
        this.keys = keys;
        this.encryption = encryption;
        this.unknownAccountHash = hasher.hash("unused login verification value");
        this.asymmetricKeys = asymmetricKeys;
    }

    public NewCredentials create(String masterPassword) {
        byte[] keySalt = keys.newSalt();
        SecretKey masterKey = keys.deriveWrappingKey(masterPassword, keySalt);
        String recoveryKey = keys.newRecoveryKey();
        KeyPair keyPair = asymmetricKeys.newKeyPair();
        String publicKey = asymmetricKeys.encodePublicKey(keyPair.getPublic());
        String encryptedPrivateKey = encryption.encrypt(
                asymmetricKeys.encodePrivateKey(keyPair.getPrivate()), masterKey);
        StoredCredentials stored = new StoredCredentials(
                hasher.hash(masterPassword),
                toBase64(keySalt),
                recoveryDataFor(masterKey, recoveryKey),
                publicKey,
                encryptedPrivateKey);
        return new NewCredentials(stored, recoveryKey);
    }

    public PublicKey publicKey(StoredCredentials stored) {
        return asymmetricKeys.decodePublicKey(stored.publicKey());
    }

    public PrivateKey privateKey(SecretKey masterKey, StoredCredentials stored) {
        String encoded = encryption.decrypt(stored.encryptedPrivateKey(), masterKey);
        return asymmetricKeys.decodePrivateKey(encoded);
    }

    public boolean matches(String masterPassword, StoredCredentials stored) {
        return hasher.matches(masterPassword, stored.passwordHash());
    }

    public SecretKey masterKey(String masterPassword, StoredCredentials stored) {
        return keys.deriveWrappingKey(masterPassword, Base64.getDecoder().decode(stored.keyMaterial()));
    }

    void verifyWithoutAccount(String masterPassword) {
        hasher.matches(masterPassword, unknownAccountHash);
    }

    public SecretKey recoverMasterKey(String recoveryKey, StoredCredentials stored) {
        String recoveryData = stored.recoveryData();
        if (recoveryData == null) {
            throw new VaultException("The stored recovery data is missing.");
        }
        String[] parts = recoveryData.split(Pattern.quote(RECOVERY_DATA_SEPARATOR), 3);
        if (parts.length != 2) {
            throw new VaultException("The stored recovery data is invalid.");
        }
        byte[] recoverySalt = Base64.getDecoder().decode(parts[0]);
        SecretKey recoveryWrappingKey = keys.deriveWrappingKey(recoveryKey, recoverySalt);
        return encryption.unwrapKey(parts[1], recoveryWrappingKey);
    }

    private String recoveryDataFor(SecretKey masterKey, String recoveryKey) {
        byte[] recoverySalt = keys.newSalt();
        SecretKey recoveryWrappingKey = keys.deriveWrappingKey(recoveryKey, recoverySalt);
        String lockedMasterKey = encryption.wrapKey(masterKey, recoveryWrappingKey);
        return toBase64(recoverySalt) + RECOVERY_DATA_SEPARATOR + lockedMasterKey;
    }

    private String toBase64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }
}
