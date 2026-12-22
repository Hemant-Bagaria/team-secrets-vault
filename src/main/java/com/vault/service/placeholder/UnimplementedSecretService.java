package com.vault.service.placeholder;

import com.vault.model.NewSecret;
import com.vault.model.SecretSummary;
import com.vault.service.SecretService;
import java.util.List;

public class UnimplementedSecretService implements SecretService {
    @Override
    public List<SecretSummary> listVisible(long userId) {
        return List.of();
    }

    @Override
    public List<SecretSummary> listOwned(long userId) {
        return List.of();
    }

    @Override
    public List<SecretSummary> listSharedWith(long userId) {
        return List.of();
    }

    @Override
    public List<SecretSummary> listRequestable(long userId) {
        return List.of();
    }

    @Override
    public void createSecret(long ownerId, NewSecret newSecret) {
        throw NotImplementedYet.exceptionFor("Adding secrets");
    }

    @Override
    public String reveal(long userId, long secretId) {
        throw NotImplementedYet.exceptionFor("Revealing secrets");
    }

    @Override
    public void changeValue(long userId, long secretId, String newValue) {
        throw NotImplementedYet.exceptionFor("Changing secrets");
    }

    @Override
    public void delete(long userId, long secretId) {
        throw NotImplementedYet.exceptionFor("Deleting secrets");
    }
}
