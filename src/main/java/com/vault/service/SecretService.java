package com.vault.service;

import com.vault.model.NewSecret;
import com.vault.model.SecretSummary;
import java.util.List;

public interface SecretService {
    List<SecretSummary> listVisible(long userId);

    List<SecretSummary> listOwned(long userId);

    List<SecretSummary> listSharedWith(long userId);

    List<SecretSummary> listRequestable(long userId);

    void createSecret(long ownerId, NewSecret newSecret);

    String reveal(long userId, long secretId);

    void changeValue(long userId, long secretId, String newValue);

    void delete(long userId, long secretId);
}
