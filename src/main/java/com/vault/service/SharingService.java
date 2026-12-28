package com.vault.service;

public interface SharingService {
    default boolean isAvailable() {
        return true;
    }

    void share(long ownerId, long secretId, String username);

    void unshare(long ownerId, long secretId, String username);
}
