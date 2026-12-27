package com.vault.repository;

import com.vault.model.LoginState;
import com.vault.model.StoredCredentials;
import com.vault.model.UserAccount;
import java.util.Optional;

public interface UserRepository {
    Optional<UserAccount> findById(long userId);

    Optional<UserAccount> findByUsername(String username);

    boolean existsByUsername(String username);

    UserAccount create(String username, StoredCredentials credentials);

    void saveLoginState(long userId, LoginState loginState);
}
