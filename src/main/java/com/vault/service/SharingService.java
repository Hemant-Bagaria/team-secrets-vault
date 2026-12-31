package com.vault.service;

import com.vault.model.Session;

public interface SharingService {
    default boolean isAvailable() {
        return true;
    }

    void share(Session ownerSession, long secretId, String username);

    /** Returns the number of accounts newly granted access. */
    int shareWithEveryone(Session ownerSession, long secretId);

    void unshare(Session ownerSession, long secretId, String username);
}
