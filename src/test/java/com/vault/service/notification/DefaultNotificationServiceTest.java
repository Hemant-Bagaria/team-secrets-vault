package com.vault.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.model.NewSecret;
import com.vault.model.Session;
import com.vault.model.StoredCredentials;
import com.vault.model.User;
import com.vault.repository.jdbc.Database;
import com.vault.repository.jdbc.JdbcAccessRequestRepository;
import com.vault.repository.jdbc.JdbcAuditLogRepository;
import com.vault.repository.jdbc.JdbcOwnershipTransferRepository;
import com.vault.repository.jdbc.JdbcSecretRepository;
import com.vault.repository.jdbc.JdbcSecretShareRepository;
import com.vault.repository.jdbc.JdbcUserRepository;
import com.vault.repository.jdbc.TestDatabase;
import com.vault.service.audit.DefaultAuditService;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.RsaKeyService;
import com.vault.service.request.DefaultAccessRequestService;
import com.vault.service.report.DefaultReportService;
import com.vault.service.secret.DefaultSecretService;
import com.vault.service.transfer.DefaultTransferService;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class DefaultNotificationServiceTest {
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-27T12:00:00Z"), ZoneOffset.UTC);

    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);
    private final JdbcSecretRepository secretRepository = new JdbcSecretRepository(database);
    private final JdbcSecretShareRepository shareRepository = new JdbcSecretShareRepository(database);
    private final JdbcAccessRequestRepository requestRepository = new JdbcAccessRequestRepository(database);
    private final JdbcOwnershipTransferRepository transferRepository = new JdbcOwnershipTransferRepository(database);
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final RsaKeyService asymmetricKeys = new RsaKeyService(1024);
    private final DefaultAuditService audit = new DefaultAuditService(new JdbcAuditLogRepository(database));
    private final DefaultSecretService secrets =
            new DefaultSecretService(secretRepository, shareRepository, encryption, asymmetricKeys, audit);
    private final DefaultAccessRequestService requests = new DefaultAccessRequestService(
            requestRepository, secretRepository, shareRepository, users, asymmetricKeys, audit, FIXED_CLOCK);
    private final DefaultTransferService transfers =
            new DefaultTransferService(transferRepository, secretRepository, users, asymmetricKeys, audit, FIXED_CLOCK);
    private final DefaultNotificationService notifications = new DefaultNotificationService(
            requestRepository, transferRepository, secrets, new ExpiryPolicy(), FIXED_CLOCK);
    private final Session alice = newSession("alice");
    private final Session bob = newSession("bob");

    @Test
    void loginSummaryShowsPendingRequestsTransfersAndExpiryAlerts() {
        LocalDate today = LocalDate.now(FIXED_CLOCK);
        long expiringId = createSecret(alice, "old-token", today.minusDays(2));
        createSecret(alice, "soon-token", today.plusDays(5));
        createSecret(alice, "safe-token", today.plusDays(30));

        requests.requestAccess(bob.user().id(), expiringId, "Need access");
        long bobSecret = createSecret(bob, "bob-key", null);
        transfers.transferSecret(bob, bobSecret, "alice");

        List<String> summary = notifications.loginSummary(alice.user().id());

        assertTrue(summary.stream().anyMatch(line -> line.contains("Pending access requests for you: 1")));
        assertTrue(summary.stream().anyMatch(line -> line.contains("Pending ownership transfers for you: 1")));
        assertTrue(summary.stream().anyMatch(line -> line.contains("EXPIRED: 'old-token'")));
        assertTrue(summary.stream().anyMatch(line -> line.contains("Expiring soon (7 days): 'soon-token'")));
        assertTrue(summary.stream().noneMatch(line -> line.contains("safe-token")));
    }

    @Test
    void requestDecisionIsShownOnceOnNextLogin() {
        long secretId = createSecret(alice, "prod-db", null);
        requests.requestAccess(bob.user().id(), secretId, "Need it");
        long requestId = requests.pendingForOwner(alice.user().id()).get(0).id();
        requests.approve(alice, requestId);

        List<String> firstLogin = notifications.loginSummary(bob.user().id());
        List<String> secondLogin = notifications.loginSummary(bob.user().id());

        assertEquals(1, firstLogin.stream().filter(line -> line.contains("approved")).count());
        assertTrue(secondLogin.stream().noneMatch(line -> line.contains("approved")));
    }

    @Test
    void expiryAlertsAndReportsUseTheLocalDateAcrossTheUtcDayBoundary() {
        Clock localClock = Clock.fixed(Instant.parse("2026-12-28T02:00:00Z"), ZoneId.of("America/Los_Angeles"));
        var localNotifications = new DefaultNotificationService(
                requestRepository, transferRepository, secrets, new ExpiryPolicy(), localClock);
        var localReports = new DefaultReportService(secrets, audit, new ExpiryPolicy(), localClock);
        createSecret(alice, "local-token", LocalDate.of(2026, 12, 27));

        List<String> summary = localNotifications.loginSummary(alice.user().id());

        assertTrue(summary.stream().anyMatch(line -> line.startsWith("Expiring soon") && line.contains("local-token")));
        assertEquals(0, localReports.expiringSoon(alice.user().id()).get(0).daysUntilExpiry());
    }

    private long createSecret(Session owner, String name, LocalDate expiresAt) {
        secrets.createSecret(owner, new NewSecret(name, "val", Optional.ofNullable(expiresAt), false));
        return secrets.listOwned(owner.user().id()).stream()
                .filter(s -> s.name().equals(name))
                .findFirst().orElseThrow().id();
    }

    private Session newSession(String username) {
        KeyPair keyPair = asymmetricKeys.newKeyPair();
        long id = users.create(username, new StoredCredentials("hash", "salt", "recovery",
                asymmetricKeys.encodePublicKey(keyPair.getPublic()), "enc-priv")).id();
        return new Session(new User(id, username), encryption.newSecretKey(),
                keyPair.getPublic(), keyPair.getPrivate());
    }
}
