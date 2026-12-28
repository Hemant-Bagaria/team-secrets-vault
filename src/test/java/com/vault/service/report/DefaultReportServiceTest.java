package com.vault.service.report;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.vault.model.ActivitySummary;
import com.vault.model.ExpiringSecretReportRow;
import com.vault.model.NewSecret;
import com.vault.model.SecretSummary;
import com.vault.model.Session;
import com.vault.model.StoredCredentials;
import com.vault.model.User;
import com.vault.repository.jdbc.Database;
import com.vault.repository.jdbc.JdbcAuditLogRepository;
import com.vault.repository.jdbc.JdbcSecretRepository;
import com.vault.repository.jdbc.JdbcSecretShareRepository;
import com.vault.repository.jdbc.JdbcUserRepository;
import com.vault.repository.jdbc.TestDatabase;
import com.vault.service.audit.DefaultAuditService;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.RsaKeyService;
import com.vault.service.notification.ExpiryPolicy;
import com.vault.service.secret.DefaultSecretService;
import com.vault.service.sharing.DefaultSharingService;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class DefaultReportServiceTest {
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-27T12:00:00Z"), ZoneOffset.UTC);

    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);
    private final JdbcSecretRepository secretRepository = new JdbcSecretRepository(database);
    private final JdbcSecretShareRepository shareRepository = new JdbcSecretShareRepository(database);
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final RsaKeyService asymmetricKeys = new RsaKeyService(1024);
    private final DefaultAuditService audit = new DefaultAuditService(new JdbcAuditLogRepository(database));
    private final DefaultSecretService secrets =
            new DefaultSecretService(secretRepository, shareRepository, encryption, asymmetricKeys, audit);
    private final DefaultSharingService sharing =
            new DefaultSharingService(secretRepository, shareRepository, users, asymmetricKeys, encryption, audit);
    private final DefaultReportService reports =
            new DefaultReportService(secrets, audit, new ExpiryPolicy(), FIXED_CLOCK);
    private final Session alice = newSession("alice");
    private final Session bob = newSession("bob");

    @Test
    void expiringSoonListsAccessibleExpiredAndSoonSecretsSortedSoonestFirst() {
        LocalDate today = LocalDate.now(FIXED_CLOCK);
        createSecret(alice, "two-weeks", today.plusDays(12));
        createSecret(alice, "expired", today.minusDays(1));
        createSecret(alice, "later", today.plusDays(60));
        long sharedSoon = createSecret(bob, "shared-soon", today.plusDays(3));
        sharing.share(bob, sharedSoon, "alice");

        List<ExpiringSecretReportRow> rows = reports.expiringSoon(alice.user().id());

        assertEquals(List.of("expired", "shared-soon", "two-weeks"),
                rows.stream().map(ExpiringSecretReportRow::secretName).toList());
        assertEquals("EXPIRED", rows.get(0).alertLevel());
        assertEquals("7 days", rows.get(1).alertLevel());
        assertEquals("14 days", rows.get(2).alertLevel());
    }

    @Test
    void myAccessIncludesOwnedAndSharedButNotOtherPeoplesSecrets() {
        createSecret(alice, "alice-own", null);
        long bobShared = createSecret(bob, "bob-shared", null);
        createSecret(bob, "bob-unshared", null);
        sharing.share(bob, bobShared, "alice");

        List<String> names = reports.myAccess(alice.user().id()).stream().map(SecretSummary::name).toList();

        assertEquals(List.of("alice-own", "bob-shared"), names);
    }

    @Test
    void activitySummaryCountsVisibleAuditActions() {
        long secretId = createSecret(alice, "db", null);
        secrets.reveal(alice, secretId);
        secrets.reveal(alice, secretId);

        ActivitySummary summary = reports.activitySummary(alice.user().id());

        assertEquals(3L, summary.totalEntries());
        assertEquals(1L, summary.countByAction().get("SECRET_ADDED"));
        assertEquals(2L, summary.countByAction().get("SECRET_REVEALED"));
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
