package com.vault.service;

import com.vault.model.Session;
import javax.crypto.SecretKey;

public interface AuthService {
    /** Returns the recovery key, which is shown to the user only once. */
    String register(String username, String masterPassword);

    Session login(String username, String masterPassword);

    /** Rebuilds the master key using the recovery key issued at registration. */
    SecretKey recoverMasterKey(String username, String recoveryKey);
}
