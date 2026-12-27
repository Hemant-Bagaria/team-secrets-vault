package com.vault.service.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.vault.exception.EncryptionException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class RsaKeyServiceTest {
    private final RsaKeyService rsa = new RsaKeyService(2048);
    private final AesGcmEncryptionService aes = new AesGcmEncryptionService();

    @Test
    void wrapAndUnwrapPreservesTheAesSecretKey() {
        KeyPair pair = rsa.newKeyPair();
        SecretKey original = aes.newSecretKey();

        String wrapped = rsa.wrapKey(original, pair.getPublic());
        SecretKey unwrapped = rsa.unwrapKey(wrapped, pair.getPrivate());

        assertArrayEquals(original.getEncoded(), unwrapped.getEncoded());
    }

    @Test
    void encodeAndDecodeRoundTripsBothKeys() {
        KeyPair pair = rsa.newKeyPair();
        PublicKey decodedPublic = rsa.decodePublicKey(rsa.encodePublicKey(pair.getPublic()));
        PrivateKey decodedPrivate = rsa.decodePrivateKey(rsa.encodePrivateKey(pair.getPrivate()));
        SecretKey original = aes.newSecretKey();

        String wrapped = rsa.wrapKey(original, decodedPublic);

        assertArrayEquals(original.getEncoded(), rsa.unwrapKey(wrapped, decodedPrivate).getEncoded());
    }

    @Test
    void unwrapFailsWithTheWrongPrivateKey() {
        KeyPair alice = rsa.newKeyPair();
        KeyPair bob = rsa.newKeyPair();
        String wrapped = rsa.wrapKey(aes.newSecretKey(), alice.getPublic());

        assertThrows(EncryptionException.class, () -> rsa.unwrapKey(wrapped, bob.getPrivate()));
    }
}
