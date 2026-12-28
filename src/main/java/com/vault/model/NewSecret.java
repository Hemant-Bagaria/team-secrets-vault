package com.vault.model;

import java.time.LocalDate;
import java.util.Optional;

/** When private, only the current owner can access the secret, and sharing and access requests are disabled. */
public record NewSecret(String name, String value, Optional<LocalDate> expiresAt, boolean isPrivate) { }
