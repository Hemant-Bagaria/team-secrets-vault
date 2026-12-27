package com.vault.repository;

import com.vault.model.EncryptedSecret;
import com.vault.model.Secret;
import com.vault.model.SecretListing;
import java.util.List;
import java.util.Optional;

public interface SecretRepository {
    Secret create(long ownerId, EncryptedSecret secret, String ownerWrappedKey);

    Optional<Secret> findById(long secretId);

    List<SecretListing> findVisibleTo(long userId);

    boolean existsByOwnerAndName(long ownerId, String name);

    Optional<String> findWrappedKey(long secretId, long userId);

    void updateValue(long secretId, String encryptedValue);

    void delete(long secretId);
}
