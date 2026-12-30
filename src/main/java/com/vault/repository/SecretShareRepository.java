package com.vault.repository;

import com.vault.model.Secret;
import java.util.Map;
import java.util.Set;

public interface SecretShareRepository {
    void addShare(Secret secret, long userId, String wrappedKey);

    Map<Long, String> findUnsharedPublicKeys(Secret secret);

    int addShares(Secret secret, Map<Long, String> wrappedKeys);

    void revokeAndRotate(Secret secret, long revokedUserId, String encryptedValue, Map<Long, String> wrappedKeys);

    Set<Long> findRecipientIds(long secretId);

    boolean isSharedWith(long secretId, long userId);

    Set<Long> findSharedSecretIds(long userId);
}
