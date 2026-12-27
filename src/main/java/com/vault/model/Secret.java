package com.vault.model;

import java.time.LocalDate;
import java.util.Optional;

public record Secret(long id, String name, String encryptedValue, long ownerId, boolean isPrivate,
                     Optional<LocalDate> expiresAt) { }
