package com.vault.repository;

import com.vault.model.AccessRequest;
import com.vault.model.PendingRequestView;
import com.vault.model.RequestStatus;
import com.vault.model.Secret;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface AccessRequestRepository {
    AccessRequest create(long secretId, long requesterId, String reason);

    Optional<AccessRequest> findById(long requestId);

    boolean hasPendingRequest(long secretId, long requesterId);

    List<PendingRequestView> findPendingForOwner(long ownerId);

    List<String> consumeUnnotifiedDecisions(long requesterId);

    void decide(long requestId, RequestStatus status, LocalDateTime decidedAt);

    void approveAndShare(long requestId, Secret secret, long requesterId, String wrappedKey, LocalDateTime decidedAt);
}
