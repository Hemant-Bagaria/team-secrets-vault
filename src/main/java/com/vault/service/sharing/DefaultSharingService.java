package com.vault.service.sharing;

import com.vault.exception.VaultException;
import com.vault.model.AuditAction;
import com.vault.model.Secret;
import com.vault.model.Session;
import com.vault.model.UserAccount;
import com.vault.repository.SecretRepository;
import com.vault.repository.SecretShareRepository;
import com.vault.repository.UserRepository;
import com.vault.service.AsymmetricKeyService;
import com.vault.service.AuditService;
import com.vault.service.SharingService;
import java.security.PublicKey;
import javax.crypto.SecretKey;

public class DefaultSharingService implements SharingService {
    private final SecretRepository secrets;
    private final SecretShareRepository shares;
    private final UserRepository users;
    private final AsymmetricKeyService asymmetricKeys;
    private final AuditService audit;

    public DefaultSharingService(SecretRepository secrets, SecretShareRepository shares, UserRepository users,
                                 AsymmetricKeyService asymmetricKeys, AuditService audit) {
        this.secrets = secrets;
        this.shares = shares;
        this.users = users;
        this.asymmetricKeys = asymmetricKeys;
        this.audit = audit;
    }

    @Override
    public void share(Session ownerSession, long secretId, String username) {
        long ownerId = ownerSession.user().id();
        Secret secret = requireOwnedSecret(ownerId, secretId, "share");
        UserAccount recipient = requireUser(username);
        if (recipient.id() == ownerId) {
            throw new VaultException("You cannot share a secret with yourself.");
        }
        if (shares.isSharedWith(secretId, recipient.id())) {
            throw new VaultException("This secret is already shared with " + recipient.username() + ".");
        }
        SecretKey secretKey = unwrapOwnerSecretKey(ownerSession, secret);
        PublicKey recipientKey = asymmetricKeys.decodePublicKey(recipient.credentials().publicKey());
        String wrappedForRecipient = asymmetricKeys.wrapKey(secretKey, recipientKey);
        shares.addShare(secretId, recipient.id(), wrappedForRecipient);
        audit.record(ownerId, AuditAction.SECRET_SHARED, secret);
    }

    @Override
    public void unshare(long ownerId, long secretId, String username) {
        Secret secret = requireOwnedSecret(ownerId, secretId, "unshare");
        UserAccount recipient = requireUser(username);
        if (!shares.isSharedWith(secretId, recipient.id())) {
            throw new VaultException("This secret is not shared with " + recipient.username() + ".");
        }
        shares.removeShare(secretId, recipient.id());
        audit.record(ownerId, AuditAction.SECRET_UNSHARED, secret);
    }

    private Secret requireOwnedSecret(long userId, long secretId, String action) {
        Secret secret = secrets.findById(secretId)
                .orElseThrow(() -> new VaultException("That secret does not exist."));
        if (secret.ownerId() != userId) {
            throw new VaultException("Only the owner can " + action + " a secret.");
        }
        return secret;
    }

    private UserAccount requireUser(String username) {
        String cleanUsername = username == null ? "" : username.trim();
        if (cleanUsername.isEmpty()) {
            throw new VaultException("Username cannot be empty.");
        }
        return users.findByUsername(cleanUsername)
                .orElseThrow(() -> new VaultException("User '" + cleanUsername + "' does not exist."));
    }

    private SecretKey unwrapOwnerSecretKey(Session ownerSession, Secret secret) {
        String wrappedKey = secrets.findWrappedKey(secret.id(), ownerSession.user().id())
                .orElseThrow(() -> new VaultException("You do not have access to this secret."));
        return asymmetricKeys.unwrapKey(wrappedKey, ownerSession.privateKey());
    }
}
