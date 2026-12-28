package com.vault.service.placeholder;

import com.vault.exception.VaultException;
import com.vault.model.NewSecret;
import com.vault.model.SecretSummary;
import com.vault.service.SecretService;
import java.util.List;

public class UnimplementedSecretService implements SecretService {
    private static final String SECRETS_UNAVAILABLE = "Secrets are not implemented yet.";

    @Override
    public List<SecretSummary> listVisible(long userId) {
        throw new VaultException(SECRETS_UNAVAILABLE);
    }

    @Override
    public List<SecretSummary> listOwned(long userId) {
        throw new VaultException(SECRETS_UNAVAILABLE);
    }

    @Override
    public List<SecretSummary> listSharedWith(long userId) {
        throw new VaultException(SECRETS_UNAVAILABLE);
    }

    @Override
    public List<SecretSummary> listRequestable(long userId) {
        throw new VaultException(SECRETS_UNAVAILABLE);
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
