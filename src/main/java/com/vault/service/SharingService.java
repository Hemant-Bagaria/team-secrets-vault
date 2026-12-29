package com.vault.service;

import com.vault.model.Session;

public interface SharingService {
    default boolean isAvailable() {
        return true;
    }

    void share(Session ownerSession, long secretId, String username);

    void unshare(Session ownerSession, long secretId, String username);
}
