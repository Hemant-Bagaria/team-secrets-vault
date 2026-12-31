package com.vault.model;

import java.time.LocalDate;
import java.util.Optional;

public record SecretListing(long id, String name, long ownerId, String ownerName, boolean isPrivate, Optional<LocalDate> expiresAt) { }
