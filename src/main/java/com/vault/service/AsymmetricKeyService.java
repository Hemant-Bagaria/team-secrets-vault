package com.vault.service;

import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.SecretKey;

/** Wraps and unwraps secret keys for individual users using per-user asymmetric key pairs. */
public interface AsymmetricKeyService {
    KeyPair newKeyPair();

    String encodePublicKey(PublicKey publicKey);

    PublicKey decodePublicKey(String encoded);

    String encodePrivateKey(PrivateKey privateKey);

    PrivateKey decodePrivateKey(String encoded);

    String wrapKey(SecretKey secretKey, PublicKey recipientPublicKey);

    SecretKey unwrapKey(String wrappedKey, PrivateKey recipientPrivateKey);
}
