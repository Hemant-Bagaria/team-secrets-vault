package com.vault.repository.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.model.AuditAction;
import com.vault.model.AuditEntry;
import com.vault.model.EncryptedSecret;
import com.vault.model.Secret;
import com.vault.model.StoredCredentials;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class JdbcAuditLogRepositoryTest {
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcAuditLogRepository auditLog = new JdbcAuditLogRepository(database);
    private final JdbcSecretRepository secrets = new JdbcSecretRepository(database);
    private final long aliceId = newUser("alice");
    private final long bobId = newUser("bob");
    private final Secret aliceSecret = secrets.create(aliceId,
            new EncryptedSecret("db", "cipher", false, Optional.empty()), "key");

    @Test
    void anEntryIsVisibleToThePersonWhoActed() {
        auditLog.append(aliceId, AuditAction.SECRET_ADDED, aliceSecret);

        AuditEntry entry = auditLog.findVisibleTo(aliceId).get(0);

        assertEquals("alice", entry.username());
        assertEquals("SECRET_ADDED", entry.action());
        assertEquals(Optional.of("db"), entry.secretName());
    }

    @Test
    void theOwnerSeesWhatSomeoneElseDidToTheirSecret() {
        auditLog.append(bobId, AuditAction.SECRET_REVEALED, aliceSecret);

        assertEquals("bob", auditLog.findVisibleTo(aliceId).get(0).username());
    }

    @Test
    void otherPeopleDoNotSeeTheEntry() {
        auditLog.append(aliceId, AuditAction.SECRET_ADDED, aliceSecret);

        assertTrue(auditLog.findVisibleTo(bobId).isEmpty());
    }

    @Test
    void newestEntriesComeFirst() {
        auditLog.append(aliceId, AuditAction.SECRET_ADDED, aliceSecret);
        auditLog.append(aliceId, AuditAction.SECRET_REVEALED, aliceSecret);

        List<String> actions = auditLog.findVisibleTo(aliceId).stream().map(AuditEntry::action).toList();

        assertEquals(List.of("SECRET_REVEALED", "SECRET_ADDED"), actions);
    }

    @Test
    void entriesSurviveDeletingTheSecret() {
        auditLog.append(aliceId, AuditAction.SECRET_DELETED, aliceSecret);
        secrets.delete(aliceSecret.id());

        assertEquals(Optional.of("db"), auditLog.findVisibleTo(aliceId).get(0).secretName());
    }

    private long newUser(String username) {
        return new JdbcUserRepository(database)
                .create(username, new StoredCredentials("hash", "salt", "recovery")).id();
    }
}
