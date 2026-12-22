package com.vault.service.auth;

import com.vault.model.StoredCredentials;

public record NewCredentials(StoredCredentials stored, String recoveryKey) { }
