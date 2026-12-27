package com.vault.repository;

import com.vault.exception.VaultException;
import com.vault.model.LoginState;
import com.vault.model.StoredCredentials;
import com.vault.model.UserAccount;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/** Keeps users in memory until the JDBC repository replaces it. Usernames are not case sensitive, like MySQL. */
public class InMemoryUserRepository implements UserRepository {
    private final Map<Long, UserAccount> accountsById = new LinkedHashMap<>();
    private long lastId;

    @Override
    public synchronized Optional<UserAccount> findById(long userId) {
        return Optional.ofNullable(accountsById.get(userId));
    }

    @Override
    public synchronized Optional<UserAccount> findByUsername(String username) {
        return accountsById.values().stream()
                .filter(account -> account.username().equalsIgnoreCase(username))
                .findFirst();
    }

    @Override
    public boolean existsByUsername(String username) {
        return findByUsername(username).isPresent();
    }

    @Override
    public synchronized UserAccount create(String username, StoredCredentials credentials) {
        if (existsByUsername(username)) {
            throw new VaultException("That username is already taken.");
        }
        UserAccount account = new UserAccount(++lastId, username, credentials, LoginState.clear());
        accountsById.put(account.id(), account);
        return account;
    }

    @Override
    public synchronized void saveLoginState(long userId, LoginState loginState) {
        UserAccount account = accountsById.get(userId);
        if (account == null) {
            throw new IllegalArgumentException("There is no user with id " + userId + ".");
        }
        accountsById.put(userId, account.withLoginState(loginState));
    }
}
