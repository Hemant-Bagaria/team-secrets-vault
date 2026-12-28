package com.vault.service;

import com.vault.model.NewSecret;
import com.vault.model.SecretSummary;
import com.vault.model.Session;
import java.util.List;

public interface SecretService {
    List<SecretSummary> listVisible(long userId);

    List<SecretSummary> listOwned(long userId);

    List<SecretSummary> listSharedWith(long userId);

    List<SecretSummary> listRequestable(long userId);

    void createSecret(Session session, NewSecret newSecret);

    String reveal(Session session, long secretId);

    void changeValue(Session session, long secretId, String newValue);

    void delete(long userId, long secretId);
}
