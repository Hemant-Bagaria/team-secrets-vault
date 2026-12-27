package com.vault.model;

public record StoredCredentials(String passwordHash, String keyMaterial, String recoveryData,
                                String publicKey, String encryptedPrivateKey) { }
