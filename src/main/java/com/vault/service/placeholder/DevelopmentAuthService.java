package com.vault.service.placeholder;

import com.vault.exception.VaultException;
import com.vault.model.User;
import com.vault.service.AuthService;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** In-memory authentication for the base branch, replaced by the authentication PR. */
public class DevelopmentAuthService implements AuthService {
    private static final int SALT_BYTES = 16;
    private static final int RECOVERY_KEY_BYTES = 32;
    private static final int HASH_BITS = 256;
    private static final int ITERATIONS = 600_000;

    private record Account(User user, byte[] salt, byte[] passwordHash) { }

    private final SecureRandom random = new SecureRandom();
    private final Map<String, Account> accountsByUsername = new HashMap<>();

    @Override
    public String register(String username, String masterPassword) {
        if (username.isBlank()) {
            throw new VaultException("Username cannot be empty.");
        }
        if (masterPassword == null || masterPassword.isBlank()) {
            throw new VaultException("Master password cannot be empty.");
        }
        String lookupName = username.toLowerCase(Locale.ROOT);
        if (accountsByUsername.containsKey(lookupName)) {
            throw new VaultException("That username is already taken.");
        }
        long newUserId = accountsByUsername.size() + 1L;
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        byte[] recoveryKey = new byte[RECOVERY_KEY_BYTES];
        random.nextBytes(recoveryKey);
        try {
            accountsByUsername.put(lookupName,
                    new Account(new User(newUserId, username), salt, hash(masterPassword, salt)));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(recoveryKey);
        } finally {
            Arrays.fill(recoveryKey, (byte) 0);
        }
    }

    @Override
    public User login(String username, String masterPassword) {
        Account account = accountsByUsername.get(username.toLowerCase(Locale.ROOT));
        if (account == null || masterPassword == null) {
            throw new VaultException("Invalid username or password.");
        }
        byte[] candidate = hash(masterPassword, account.salt());
        try {
            if (!MessageDigest.isEqual(account.passwordHash(), candidate)) {
                throw new VaultException("Invalid username or password.");
            }
            return account.user();
        } finally {
            Arrays.fill(candidate, (byte) 0);
        }
    }

    private static byte[] hash(String masterPassword, byte[] salt) {
        char[] password = masterPassword.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, HASH_BITS);
        Arrays.fill(password, '\0');
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Password hashing is unavailable.", e);
        } finally {
            spec.clearPassword();
        }
    }
}
