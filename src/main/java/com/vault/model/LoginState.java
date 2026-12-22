package com.vault.model;

import java.time.Instant;
import java.util.Optional;

public record LoginState(int failedAttempts, Optional<Instant> lockedUntil) {
    public static LoginState clear() {
        return new LoginState(0, Optional.empty());
    }

    public boolean isClear() {
        return failedAttempts == 0 && lockedUntil.isEmpty();
    }
}
