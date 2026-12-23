package com.vault.model;

import java.time.LocalDate;
import java.util.Optional;

public record NewSecret(String name, String value, Optional<LocalDate> expiresAt, boolean isPrivate) { }
