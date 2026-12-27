package com.vault.repository;

import java.util.Set;

public interface SecretShareRepository {
    void addShare(long secretId, long userId, String wrappedKey);

    void removeShare(long secretId, long userId);

    boolean isSharedWith(long secretId, long userId);

    Set<Long> findSharedSecretIds(long userId);
}
