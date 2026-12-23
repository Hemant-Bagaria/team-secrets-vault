package com.vault.service.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.model.LoginState;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class LoginLockPolicyTest {
    private final MutableClock clock = new MutableClock();
    private final LoginLockPolicy policy = new LoginLockPolicy(clock);

    @Test
    void aCleanAccountIsNotLocked() {
        assertFalse(policy.isLocked(LoginState.clear()));
    }

    @Test
    void failuresBelowTheLimitDoNotLock() {
        LoginState state = failTimes(4);

        assertFalse(policy.isLocked(state));
    }

    @Test
    void failuresBelowTheLimitAreCounted() {
        assertEquals(4, failTimes(4).failedAttempts());
    }

    @Test
    void theFifthFailureLocksTheAccount() {
        assertTrue(policy.isLocked(failTimes(5)));
    }

    @Test
    void lockingResetsTheFailureCount() {
        assertEquals(0, failTimes(5).failedAttempts());
    }

    @Test
    void theLockEndsAfterFiveMinutes() {
        LoginState locked = failTimes(5);

        clock.advance(Duration.ofMinutes(5));

        assertFalse(policy.isLocked(locked));
    }

    @Test
    void theLockHoldsJustBeforeFiveMinutes() {
        LoginState locked = failTimes(5);

        clock.advance(Duration.ofMinutes(4).plusSeconds(59));

        assertTrue(policy.isLocked(locked));
    }

    @Test
    void remainingMinutesAreRoundedUp() {
        LoginState locked = failTimes(5);

        clock.advance(Duration.ofSeconds(100));

        assertEquals(4, policy.minutesUntilUnlock(locked));
    }

    private LoginState failTimes(int count) {
        LoginState state = LoginState.clear();
        for (int i = 0; i < count; i++) {
            state = policy.afterFailedAttempt(state);
        }
        return state;
    }
}
