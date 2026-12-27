package com.vault.service;

import com.vault.model.PendingRequestView;
import com.vault.model.Session;
import java.util.List;

public interface AccessRequestService {
    default boolean isAvailable() {
        return true;
    }

    void requestAccess(long userId, long secretId, String reason);

    List<PendingRequestView> pendingForOwner(long ownerId);

    void approve(Session ownerSession, long requestId);

    void reject(long ownerId, long requestId);
}
