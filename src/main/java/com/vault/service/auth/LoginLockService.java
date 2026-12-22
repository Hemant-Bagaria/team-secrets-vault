package com.vault.service.auth;

import com.vault.exception.VaultException;
import com.vault.model.LoginState;
import com.vault.model.UserAccount;
import com.vault.repository.UserRepository;

public class LoginLockService {
    private final UserRepository users;
    private final LoginLockPolicy policy;

    public LoginLockService(UserRepository users, LoginLockPolicy policy) {
        this.users = users;
        this.policy = policy;
    }

    public void ensureNotLocked(UserAccount account) {
        LoginState state = account.loginState();
        if (policy.isLocked(state)) {
            throw new VaultException("This account is locked after too many failed logins. Try again in "
                    + policy.minutesUntilUnlock(state) + " minute(s).");
        }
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
