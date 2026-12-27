package com.vault.model;

import java.time.LocalDate;
import java.util.Optional;

public record EncryptedSecret(String name, String encryptedValue, boolean isPrivate, Optional<LocalDate> expiresAt) { }
