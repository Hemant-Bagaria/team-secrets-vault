package com.vault.service;

import com.vault.model.User;

public interface AuthService {
    /** Returns the recovery key, which is shown to the user only once. */
    String register(String username, String masterPassword);

    User login(String username, String masterPassword);
}
