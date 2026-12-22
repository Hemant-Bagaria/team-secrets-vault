package com.vault.service.placeholder;

import com.vault.exception.VaultException;
import com.vault.model.User;
import com.vault.service.AuthService;
import java.util.HashMap;
import java.util.Map;

/** Warning: development only. Keeps passwords as plain text in memory. Replaced by the real AuthService. */
public class DevelopmentAuthService implements AuthService {
    private static final String FAKE_RECOVERY_KEY = "DEVELOPMENT-ONLY-RECOVERY-KEY";

    private record Account(User user, String masterPassword) { }

    private final Map<String, Account> accountsByUsername = new HashMap<>();

    @Override
    public String register(String username, String masterPassword) {
        if (username.isBlank()) {
            throw new VaultException("Username cannot be empty.");
        }
        if (accountsByUsername.containsKey(username)) {
            throw new VaultException("That username is already taken.");
        }
        long newUserId = accountsByUsername.size() + 1L;
        accountsByUsername.put(username, new Account(new User(newUserId, username), masterPassword));
        return FAKE_RECOVERY_KEY;
    }

    @Override
    public User login(String username, String masterPassword) {
        Account account = accountsByUsername.get(username);
        if (account == null || !account.masterPassword().equals(masterPassword)) {
            throw new VaultException("Invalid username or password.");
        }
        return account.user();
    }
}
