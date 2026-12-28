package com.vault.service.auth;

import com.vault.model.LoginState;
import com.vault.model.UserAccount;
import com.vault.repository.UserRepository;

public class LoginLockService {
    private static final System.Logger LOGGER = System.getLogger(LoginLockService.class.getName());

    private final UserRepository users;
    private final LoginLockPolicy policy;

    public LoginLockService(UserRepository users, LoginLockPolicy policy) {
        this.users = users;
        this.policy = policy;
    }

    public boolean isLocked(UserAccount account) {
        LoginState state = account.loginState();
        boolean locked = policy.isLocked(state);
        if (locked) {
            LOGGER.log(System.Logger.Level.DEBUG, "Login denied because account {0} is locked after failed attempts.",
                    account.id());
        }
        return locked;
    }

    public void recordFailure(UserAccount account) {
        users.saveLoginState(account.id(), policy.afterFailedAttempt(account.loginState()));
    }

    public void clearFailures(UserAccount account) {
        if (!account.loginState().isClear()) {
            users.saveLoginState(account.id(), LoginState.clear());
        }
    }
}
