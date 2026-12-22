package com.vault.service;

public interface SharingService {
    void share(long ownerId, long secretId, String username);

    void unshare(long ownerId, long secretId, String username);
}
