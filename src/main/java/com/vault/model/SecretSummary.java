package com.vault.model;

import java.time.LocalDate;
import java.util.Optional;

public record SecretSummary(long id, String name, String ownerName, AccessLevel accessLevel,
                            boolean isPrivate, Optional<LocalDate> expiresAt) { }
