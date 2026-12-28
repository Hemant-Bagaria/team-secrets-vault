package com.vault.service.placeholder;

import com.vault.service.SharingService;

public class UnimplementedSharingService implements SharingService {
    @Override
    public boolean isAvailable() {
        return false;
    }

    @Override
    public void share(long ownerId, long secretId, String username) {
        throw NotImplementedYet.exceptionFor("Sharing");
    }

    @Override
    public void unshare(long ownerId, long secretId, String username) {
        throw NotImplementedYet.exceptionFor("Unsharing");
    }
}
