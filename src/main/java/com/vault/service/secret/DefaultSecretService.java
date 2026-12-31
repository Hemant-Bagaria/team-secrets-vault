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
import com.vault.repository.SecretShareRepository;
import com.vault.service.AsymmetricKeyService;
import com.vault.service.AuditService;
import com.vault.service.EncryptionService;
import com.vault.service.SecretService;
import java.util.List;
import java.util.Set;
import javax.crypto.SecretKey;

public class DefaultSecretService implements SecretService {
    private final SecretRepository secrets;
    private final SecretShareRepository shares;
    private final EncryptionService encryption;
    private final AsymmetricKeyService asymmetricKeys;
    private final AuditService audit;

    public DefaultSecretService(SecretRepository secrets, SecretShareRepository shares,
                                EncryptionService encryption, AsymmetricKeyService asymmetricKeys,
                                AuditService audit) {
        this.secrets = secrets;
        this.shares = shares;
        this.encryption = encryption;
        this.asymmetricKeys = asymmetricKeys;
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
        Set<Long> sharedIds = shares.findSharedSecretIds(userId);
        List<SecretListing> shared = secrets.findVisibleTo(userId).stream()
                .filter(listing -> sharedIds.contains(listing.id()))
                .toList();
        return shared.stream()
                .map(listing -> toSummary(listing, userId, sharedIds))
                .toList();
    }

    @Override
    public List<SecretSummary> listRequestable(long userId) {
        Set<Long> sharedIds = shares.findSharedSecretIds(userId);
        List<SecretListing> others = secrets.findVisibleTo(userId).stream()
                .filter(listing -> listing.ownerId() != userId && !sharedIds.contains(listing.id()))
                .toList();
        return others.stream()
                .map(listing -> toSummary(listing, userId, sharedIds))
                .toList();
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
        String ownerWrappedKey = asymmetricKeys.wrapKey(secretKey, session.publicKey());
        secrets.create(ownerId, encrypted, ownerWrappedKey);
    }

    @Override
    public String reveal(Session session, long secretId) {
        Secret secret = requireSecret(secretId);
        if (secret.isPrivate() && secret.ownerId() != session.user().id()) {
            throw new VaultException("You do not have access to this secret.");
        }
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
        secrets.updateValue(secret, encryption.encrypt(newValue, secretKey));
    }

    @Override
    public void delete(long userId, long secretId) {
        Secret secret = requireOwnedSecret(userId, secretId, "delete");
        secrets.delete(secret);
    }

    private List<SecretSummary> summaries(List<SecretListing> listings, long userId) {
        Set<Long> sharedIds = shares.findSharedSecretIds(userId);
        return listings.stream().map(listing -> toSummary(listing, userId, sharedIds)).toList();
    }

    private SecretSummary toSummary(SecretListing listing, long userId, Set<Long> sharedIds) {
        AccessLevel accessLevel;
        if (listing.ownerId() == userId) {
            accessLevel = AccessLevel.OWNER;
        } else if (sharedIds.contains(listing.id())) {
            accessLevel = AccessLevel.SHARED;
        } else {
            accessLevel = AccessLevel.NONE;
        }
        return new SecretSummary(listing.id(), listing.name(), listing.ownerName(), accessLevel,
                listing.isPrivate(), listing.expiresAt());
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
        return asymmetricKeys.unwrapKey(wrappedKey, session.privateKey());
    }
}
