package com.vault.model;

import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.SecretKey;

public record Session(User user, SecretKey masterKey, PublicKey publicKey, PrivateKey privateKey) { }
