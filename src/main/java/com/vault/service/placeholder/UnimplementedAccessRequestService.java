package com.vault.service.placeholder;

import com.vault.model.PendingRequestView;
import com.vault.service.AccessRequestService;
import java.util.List;

public class UnimplementedAccessRequestService implements AccessRequestService {
    @Override
    public boolean isAvailable() {
        return false;
    }

    @Override
    public void requestAccess(long userId, long secretId, String reason) {
        throw NotImplementedYet.exceptionFor("Access requests");
    }

    @Override
    public List<PendingRequestView> pendingForOwner(long ownerId) {
        return List.of();
    }

    @Override
    public void approve(long ownerId, long requestId) {
        throw NotImplementedYet.exceptionFor("Approving requests");
    }

    @Override
    public void reject(long ownerId, long requestId) {
        throw NotImplementedYet.exceptionFor("Rejecting requests");
    }
}
