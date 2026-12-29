package com.vault.service.auth;

import com.vault.exception.VaultException;
import com.vault.model.Session;
import com.vault.model.UserAccount;
import com.vault.repository.UserRepository;
import com.vault.service.AuthService;
import java.util.regex.Pattern;
import javax.crypto.SecretKey;

public class DefaultAuthService implements AuthService {
    private static final int MAXIMUM_USERNAME_LENGTH = 50;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("[A-Za-z0-9_-]+");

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
    public Session login(String username, String masterPassword) {
        if (username == null || masterPassword == null) {
            throw invalidLogin();
        }
        UserAccount account = users.findByUsername(username.trim()).orElse(null);
        if (account == null || lockService.isLocked(account)) {
            credentials.verifyWithoutAccount(masterPassword);
            throw invalidLogin();
        }
        if (!credentials.matches(masterPassword, account.credentials())) {
            lockService.recordFailure(account);
            throw invalidLogin();
        }
        SecretKey masterKey = credentials.masterKey(masterPassword, account.credentials());
        lockService.clearFailures(account);
        var publicKey = credentials.publicKey(account.credentials());
        var privateKey = credentials.privateKey(masterKey, account.credentials());
        return new Session(account.toUser(), masterKey, publicKey, privateKey);
    }

    @Override
    public SecretKey recoverMasterKey(String username, String recoveryKey) {
        if (username == null || recoveryKey == null || recoveryKey.isBlank()) {
            throw invalidRecovery();
        }
        UserAccount account = users.findByUsername(username.trim()).orElseThrow(this::invalidRecovery);
        try {
            return credentials.recoverMasterKey(recoveryKey.trim(), account.credentials());
        } catch (IllegalArgumentException | VaultException invalidCredentials) {
            throw invalidRecovery();
        }
    }

    private String validUsername(String username) {
        String cleanUsername = username == null ? "" : username.trim();
        if (cleanUsername.isEmpty()) {
            throw new VaultException("Username cannot be empty.");
        }
        if (cleanUsername.length() > MAXIMUM_USERNAME_LENGTH) {
            throw new VaultException("Username can have at most " + MAXIMUM_USERNAME_LENGTH + " characters.");
        }
        if (!USERNAME_PATTERN.matcher(cleanUsername).matches()) {
            throw new VaultException("Username can contain only letters A-Z, digits, hyphens, and underscores.");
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

    private VaultException invalidRecovery() {
        return new VaultException("Invalid username or recovery key.");
    }
}
