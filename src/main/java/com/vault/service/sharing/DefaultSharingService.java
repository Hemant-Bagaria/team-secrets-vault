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
import com.vault.service.EncryptionService;
import com.vault.service.SharingService;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.SecretKey;

public class DefaultSharingService implements SharingService {
    private final SecretRepository secrets;
    private final SecretShareRepository shares;
    private final UserRepository users;
    private final AsymmetricKeyService asymmetricKeys;
    private final EncryptionService encryption;
    private final AuditService audit;

    public DefaultSharingService(SecretRepository secrets, SecretShareRepository shares, UserRepository users,
                                 AsymmetricKeyService asymmetricKeys, EncryptionService encryption, AuditService audit) {
        this.secrets = secrets;
        this.shares = shares;
        this.users = users;
        this.asymmetricKeys = asymmetricKeys;
        this.encryption = encryption;
        this.audit = audit;
    }

    @Override
    public void share(Session ownerSession, long secretId, String username) {
        long ownerId = ownerSession.user().id();
        Secret secret = requireShareableSecret(ownerId, secretId);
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
        shares.addShare(secret, recipient.id(), wrappedForRecipient);
        audit.record(ownerId, AuditAction.SECRET_SHARED, secret);
    }

    @Override
    public int shareWithEveryone(Session ownerSession, long secretId) {
        Secret secret = requireShareableSecret(ownerSession.user().id(), secretId);
        Map<Long, String> recipients = shares.findUnsharedPublicKeys(secret);
        if (recipients.isEmpty()) {
            return 0;
        }
        SecretKey secretKey = unwrapOwnerSecretKey(ownerSession, secret);
        Map<Long, String> wrappedKeys = new HashMap<>();
        for (var recipient : recipients.entrySet()) {
            PublicKey publicKey = asymmetricKeys.decodePublicKey(recipient.getValue());
            wrappedKeys.put(recipient.getKey(), asymmetricKeys.wrapKey(secretKey, publicKey));
        }
        return shares.addShares(secret, wrappedKeys);
    }

    private Secret requireShareableSecret(long ownerId, long secretId) {
        Secret secret = requireOwnedSecret(ownerId, secretId, "share");
        if (secret.isPrivate()) {
            throw new VaultException("Private secrets cannot be shared.");
        }
        return secret;
    }

    @Override
    public void unshare(Session ownerSession, long secretId, String username) {
        long ownerId = ownerSession.user().id();
        Secret secret = requireOwnedSecret(ownerId, secretId, "unshare");
        UserAccount recipient = requireUser(username);
        if (!shares.isSharedWith(secretId, recipient.id())) {
            throw new VaultException("This secret is not shared with " + recipient.username() + ".");
        }
        SecretKey previousKey = unwrapOwnerSecretKey(ownerSession, secret);
        SecretKey newKey = encryption.newSecretKey();
        String encryptedValue = encryption.encrypt(encryption.decrypt(secret.encryptedValue(), previousKey), newKey);
        Map<Long, String> wrappedKeys = new HashMap<>();
        wrappedKeys.put(ownerId, asymmetricKeys.wrapKey(newKey, ownerSession.publicKey()));
        if (!secret.isPrivate()) {
            for (long userId : shares.findRecipientIds(secretId)) {
                if (userId != recipient.id()) {
                    UserAccount remaining = users.findById(userId)
                            .orElseThrow(() -> new VaultException("A shared account no longer exists."));
                    PublicKey publicKey = asymmetricKeys.decodePublicKey(remaining.credentials().publicKey());
                    wrappedKeys.put(userId, asymmetricKeys.wrapKey(newKey, publicKey));
                }
            }
        }
        shares.revokeAndRotate(secret, recipient.id(), encryptedValue, wrappedKeys);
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
