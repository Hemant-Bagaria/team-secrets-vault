package com.vault.model;

import javax.crypto.SecretKey;

public record Session(User user, SecretKey masterKey) { }
