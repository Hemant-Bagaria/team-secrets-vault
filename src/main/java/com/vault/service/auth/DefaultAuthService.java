package com.vault.service.auth;

import com.vault.exception.VaultException;
import com.vault.model.User;
import com.vault.model.UserAccount;
import com.vault.repository.UserRepository;
import com.vault.service.AuthService;

public class DefaultAuthService implements AuthService {
    private static final int MAXIMUM_USERNAME_LENGTH = 50;

    private final UserRepository users;
    private final AccountCredentials credentials;
    private final LoginLockService lockService;

    public DefaultAuthService(UserRepository users, AccountCredentials credentials, LoginLockService lockService) {
        this.users = users;
        this.credentials = credentials;
        this.lockService = lockService;
    }

    @Override
    public String register(String username, String masterPassword) {
        String cleanUsername = validUsername(username);
        PasswordStrengthRule.check(masterPassword);
        requireUsernameIsFree(cleanUsername);
        NewCredentials newCredentials = credentials.create(masterPassword);
        users.create(cleanUsername, newCredentials.stored());
        return newCredentials.recoveryKey();
    }

    @Override
    public User login(String username, String masterPassword) {
        UserAccount account = users.findByUsername(username.trim()).orElseThrow(this::invalidLogin);
        lockService.ensureNotLocked(account);
        if (!credentials.matches(masterPassword, account.credentials())) {
            lockService.recordFailure(account);
            throw invalidLogin();
        }
        lockService.clearFailures(account);
        return account.toUser();
    }

    private String validUsername(String username) {
        String cleanUsername = username.trim();
        if (cleanUsername.isEmpty()) {
            throw new VaultException("Username cannot be empty.");
        }
        if (cleanUsername.length() > MAXIMUM_USERNAME_LENGTH) {
            throw new VaultException("Username can have at most " + MAXIMUM_USERNAME_LENGTH + " characters.");
        }
        return cleanUsername;
    }

    private void requireUsernameIsFree(String username) {
        if (users.existsByUsername(username)) {
            throw new VaultException("That username is already taken.");
        }
    }

    private VaultException invalidLogin() {
        return new VaultException("Invalid username or password.");
    }
}
