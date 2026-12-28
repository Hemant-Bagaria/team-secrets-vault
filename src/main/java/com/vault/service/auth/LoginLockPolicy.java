package com.vault.service.auth;

import com.vault.model.LoginState;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

public class LoginLockPolicy {
    private static final int DEFAULT_MAX_FAILED_ATTEMPTS = 5;
    private static final Duration DEFAULT_LOCK_DURATION = Duration.ofMinutes(5);
    private static final long SECONDS_PER_MINUTE = 60;

    private final int maxFailedAttempts;
    private final Duration lockDuration;
    private final Clock clock;

    public LoginLockPolicy(Clock clock) {
        this(DEFAULT_MAX_FAILED_ATTEMPTS, DEFAULT_LOCK_DURATION, clock);
    }

    public LoginLockPolicy(int maxFailedAttempts, Duration lockDuration, Clock clock) {
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockDuration = lockDuration;
        this.clock = clock;
    }

    public boolean isLocked(LoginState state) {
        return state.lockedUntil().map(clock.instant()::isBefore).orElse(false);
    }

    public LoginState afterFailedAttempt(LoginState state) {
        int failedAttempts = state.failedAttempts() + 1;
        if (failedAttempts >= maxFailedAttempts) {
            return new LoginState(0, Optional.of(clock.instant().plus(lockDuration)));
        }
        return new LoginState(failedAttempts, Optional.empty());
    }

    public long minutesUntilUnlock(LoginState state) {
        Instant lockedUntil = state.lockedUntil().orElse(clock.instant());
        long seconds = Duration.between(clock.instant(), lockedUntil).getSeconds();
        return Math.max(1, (seconds + SECONDS_PER_MINUTE - 1) / SECONDS_PER_MINUTE);
    }
}
