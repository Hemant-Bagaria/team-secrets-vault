package com.vault.service.secret;

import com.vault.exception.VaultException;
import com.vault.model.AccessLevel;
import com.vault.model.AuditAction;
import com.vault.model.EncryptedSecret;
import com.vault.model.NewSecret;
import com.vault.model.Secret;
import com.vault.model.SecretListing;
import com.vault.model.SecretSummary;
import com.vault.model.Session;
import com.vault.repository.SecretRepository;
import com.vault.service.AuditService;
import com.vault.service.EncryptionService;
import com.vault.service.SecretService;
import java.util.List;
import javax.crypto.SecretKey;

public class DefaultSecretService implements SecretService {
    private final SecretRepository secrets;
    private final EncryptionService encryption;
    private final AuditService audit;

    public DefaultSecretService(SecretRepository secrets, EncryptionService encryption, AuditService audit) {
        this.secrets = secrets;
        this.encryption = encryption;
        this.audit = audit;
    }

    @Override
    public List<SecretSummary> listVisible(long userId) {
        return summaries(secrets.findVisibleTo(userId), userId);
    }

    @Override
    public List<SecretSummary> listOwned(long userId) {
        List<SecretListing> owned = secrets.findVisibleTo(userId).stream()
                .filter(listing -> listing.ownerId() == userId)
                .toList();
        return summaries(owned, userId);
    }

    @Override
    public List<SecretSummary> listSharedWith(long userId) {
        // Nobody can share a secret yet, so nothing is shared with anyone.
        return List.of();
    }

    @Override
    public List<SecretSummary> listRequestable(long userId) {
        List<SecretListing> others = secrets.findVisibleTo(userId).stream()
                .filter(listing -> listing.ownerId() != userId)
                .toList();
        return summaries(others, userId);
    }

    @Override
    public void createSecret(Session session, NewSecret newSecret) {
        long ownerId = session.user().id();
        String name = newSecret.name().trim();
        SecretInputRules.checkName(name);
        SecretInputRules.checkValue(newSecret.value());
        requireNameIsFree(ownerId, name);
        SecretKey secretKey = encryption.newSecretKey();
        EncryptedSecret encrypted = new EncryptedSecret(name, encryption.encrypt(newSecret.value(), secretKey),
                newSecret.isPrivate(), newSecret.expiresAt());
        String ownerWrappedKey = encryption.wrapKey(secretKey, session.masterKey());
        Secret created = secrets.create(ownerId, encrypted, ownerWrappedKey);
        audit.record(ownerId, AuditAction.SECRET_ADDED, created);
    }

    @Override
    public String reveal(Session session, long secretId) {
        Secret secret = requireSecret(secretId);
        SecretKey secretKey = openSecretKey(session, secret);
        String value = encryption.decrypt(secret.encryptedValue(), secretKey);
        audit.record(session.user().id(), AuditAction.SECRET_REVEALED, secret);
        return value;
    }

    @Override
    public void changeValue(Session session, long secretId, String newValue) {
        long userId = session.user().id();
        Secret secret = requireOwnedSecret(userId, secretId, "change");
        SecretInputRules.checkValue(newValue);
        SecretKey secretKey = openSecretKey(session, secret);
        secrets.updateValue(secretId, encryption.encrypt(newValue, secretKey));
        audit.record(userId, AuditAction.SECRET_CHANGED, secret);
    }

    @Override
    public void delete(long userId, long secretId) {
        Secret secret = requireOwnedSecret(userId, secretId, "delete");
        secrets.delete(secretId);
        audit.record(userId, AuditAction.SECRET_DELETED, secret);
    }

    private List<SecretSummary> summaries(List<SecretListing> listings, long userId) {
        return listings.stream().map(listing -> toSummary(listing, userId)).toList();
    }

    private SecretSummary toSummary(SecretListing listing, long userId) {
        AccessLevel accessLevel = listing.ownerId() == userId ? AccessLevel.OWNER : AccessLevel.NONE;
        return new SecretSummary(listing.id(), listing.name(), listing.ownerName(), accessLevel,
                listing.expiresAt());
    }

    private void requireNameIsFree(long ownerId, String name) {
        if (secrets.existsByOwnerAndName(ownerId, name)) {
            throw new VaultException("You already have a secret with that name.");
        }
    }

    private Secret requireSecret(long secretId) {
        return secrets.findById(secretId).orElseThrow(() -> new VaultException("That secret does not exist."));
    }

    private Secret requireOwnedSecret(long userId, long secretId, String action) {
        Secret secret = requireSecret(secretId);
        if (secret.ownerId() != userId) {
            throw new VaultException("Only the owner can " + action + " a secret.");
        }
        return secret;
    }

    private SecretKey openSecretKey(Session session, Secret secret) {
        String wrappedKey = secrets.findWrappedKey(secret.id(), session.user().id())
                .orElseThrow(() -> new VaultException("You do not have access to this secret."));
        return encryption.unwrapKey(wrappedKey, session.masterKey());
    }
}
