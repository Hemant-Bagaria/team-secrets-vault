package com.vault.service.request;

import com.vault.exception.VaultException;
import com.vault.model.AccessRequest;
import com.vault.model.AuditAction;
import com.vault.model.PendingRequestView;
import com.vault.model.RequestStatus;
import com.vault.model.Secret;
import com.vault.model.Session;
import com.vault.model.UserAccount;
import com.vault.repository.AccessRequestRepository;
import com.vault.repository.SecretRepository;
import com.vault.repository.SecretShareRepository;
import com.vault.repository.UserRepository;
import com.vault.service.AccessRequestService;
import com.vault.service.AsymmetricKeyService;
import com.vault.service.AuditService;
import java.security.PublicKey;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.List;
import javax.crypto.SecretKey;

public class DefaultAccessRequestService implements AccessRequestService {
    private static final int MAXIMUM_REASON_LENGTH = 500;

    private final AccessRequestRepository requests;
    private final SecretRepository secrets;
    private final SecretShareRepository shares;
    private final UserRepository users;
    private final AsymmetricKeyService asymmetricKeys;
    private final AuditService audit;
    private final Clock clock;

    public DefaultAccessRequestService(AccessRequestRepository requests, SecretRepository secrets,
                                       SecretShareRepository shares, UserRepository users,
                                       AsymmetricKeyService asymmetricKeys, AuditService audit) {
        this(requests, secrets, shares, users, asymmetricKeys, audit, Clock.systemUTC());
    }

    public DefaultAccessRequestService(AccessRequestRepository requests, SecretRepository secrets,
                                       SecretShareRepository shares, UserRepository users,
                                       AsymmetricKeyService asymmetricKeys, AuditService audit, Clock clock) {
        this.requests = requests;
        this.secrets = secrets;
        this.shares = shares;
        this.users = users;
        this.asymmetricKeys = asymmetricKeys;
        this.audit = audit;
        this.clock = clock;
    }

    @Override
    public void requestAccess(long userId, long secretId, String reason) {
        String cleanReason = validReason(reason);
        Secret secret = requireSecret(secretId);
        if (secret.isPrivate()) {
            throw new VaultException("Private secrets cannot be requested.");
        }
        if (secret.ownerId() == userId) {
            throw new VaultException("You already own this secret.");
        }
        if (shares.isSharedWith(secretId, userId)) {
            throw new VaultException("You already have access to this secret.");
        }
        if (requests.hasPendingRequest(secretId, userId)) {
            throw new VaultException("You already have a pending request for this secret.");
        }
        requests.create(secretId, userId, cleanReason);
        audit.record(userId, AuditAction.ACCESS_REQUESTED, secret);
    }

    @Override
    public List<PendingRequestView> pendingForOwner(long ownerId) {
        return requests.findPendingForOwner(ownerId);
    }

    @Override
    public void approve(Session ownerSession, long requestId) {
        long ownerId = ownerSession.user().id();
        AccessRequest request = requirePendingRequest(requestId);
        Secret secret = requireOwnedSecret(ownerId, request.secretId(), "approve requests for");
        if (secret.isPrivate()) {
            throw new VaultException("Private secrets cannot be shared.");
        }
        if (shares.isSharedWith(secret.id(), request.requesterId())) {
            throw new VaultException("The requester already has access to this secret.");
        }
        UserAccount requester = users.findById(request.requesterId())
                .orElseThrow(() -> new VaultException("The requester account no longer exists."));
        SecretKey secretKey = unwrapOwnerSecretKey(ownerSession, secret);
        PublicKey requesterKey = asymmetricKeys.decodePublicKey(requester.credentials().publicKey());
        String wrappedForRequester = asymmetricKeys.wrapKey(secretKey, requesterKey);
        requests.approveAndShare(requestId, secret, requester.id(), wrappedForRequester, now());
        audit.record(ownerId, AuditAction.ACCESS_APPROVED, secret);
    }

    @Override
    public void reject(long ownerId, long requestId) {
        AccessRequest request = requirePendingRequest(requestId);
        Secret secret = requireOwnedSecret(ownerId, request.secretId(), "reject requests for");
        requests.decide(requestId, RequestStatus.REJECTED, now());
        audit.record(ownerId, AuditAction.ACCESS_REJECTED, secret);
    }

    private String validReason(String reason) {
        String cleanReason = reason == null ? "" : reason.trim();
        if (cleanReason.isEmpty()) {
            throw new VaultException("Please provide a reason for requesting access.");
        }
        if (cleanReason.length() > MAXIMUM_REASON_LENGTH) {
            throw new VaultException("Reason can have at most " + MAXIMUM_REASON_LENGTH + " characters.");
        }
        return cleanReason;
    }

    private Secret requireSecret(long secretId) {
        return secrets.findById(secretId)
                .orElseThrow(() -> new VaultException("That secret does not exist."));
    }

    private AccessRequest requirePendingRequest(long requestId) {
        AccessRequest request = requests.findById(requestId)
                .orElseThrow(() -> new VaultException("That access request does not exist."));
        if (request.status() != RequestStatus.PENDING) {
            throw new VaultException("That access request has already been decided.");
        }
        return request;
    }

    private Secret requireOwnedSecret(long userId, long secretId, String action) {
        Secret secret = requireSecret(secretId);
        if (secret.ownerId() != userId) {
            throw new VaultException("Only the owner can " + action + " a secret.");
        }
        return secret;
    }

    private SecretKey unwrapOwnerSecretKey(Session ownerSession, Secret secret) {
        String wrappedKey = secrets.findWrappedKey(secret.id(), ownerSession.user().id())
                .orElseThrow(() -> new VaultException("You do not have access to this secret."));
        return asymmetricKeys.unwrapKey(wrappedKey, ownerSession.privateKey());
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock);
    }
}
