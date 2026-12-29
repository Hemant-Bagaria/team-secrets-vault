package com.vault.service.crypto;

import com.vault.exception.EncryptionException;
import com.vault.service.AsymmetricKeyService;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.SecretKey;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/** RSA-2048 OAEP (SHA-256) implementation for locking secret keys for another user without their master password. */
public class RsaKeyService implements AsymmetricKeyService {
    private static final String RSA_ALGORITHM = "RSA";
    private static final String AES_ALGORITHM = "AES";
    private static final String CIPHER_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final int KEY_BITS = 2048;

    private final int keyBits;

    public RsaKeyService() {
        this(KEY_BITS);
    }

    public RsaKeyService(int keyBits) {
        this.keyBits = keyBits;
    }

    @Override
    public KeyPair newKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA_ALGORITHM);
            generator.initialize(keyBits);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA is not available.", e);
        }
    }

    @Override
    public String encodePublicKey(PublicKey publicKey) {
        return toBase64(publicKey.getEncoded());
    }

    @Override
    public PublicKey decodePublicKey(String encoded) {
        try {
            KeyFactory factory = KeyFactory.getInstance(RSA_ALGORITHM);
            return factory.generatePublic(new X509EncodedKeySpec(fromBase64(encoded)));
        } catch (GeneralSecurityException e) {
            throw new EncryptionException();
        }
    }

    @Override
    public String encodePrivateKey(PrivateKey privateKey) {
        return toBase64(privateKey.getEncoded());
    }

    @Override
    public PrivateKey decodePrivateKey(String encoded) {
        try {
            KeyFactory factory = KeyFactory.getInstance(RSA_ALGORITHM);
            return factory.generatePrivate(new PKCS8EncodedKeySpec(fromBase64(encoded)));
        } catch (GeneralSecurityException e) {
            throw new EncryptionException();
        }
    }

    @Override
    public String wrapKey(SecretKey secretKey, PublicKey recipientPublicKey) {
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, recipientPublicKey, OAEP_SHA256);
            return toBase64(cipher.doFinal(secretKey.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA key wrapping failed unexpectedly.", e);
        }
    }

    @Override
    public SecretKey unwrapKey(String wrappedKey, PrivateKey recipientPrivateKey) {
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, recipientPrivateKey, OAEP_SHA256);
            byte[] keyBytes = cipher.doFinal(fromBase64(wrappedKey));
            return new SecretKeySpec(keyBytes, AES_ALGORITHM);
        } catch (BadPaddingException | IllegalBlockSizeException wrongKeyOrCorrupted) {
            throw new EncryptionException();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA key unwrapping failed unexpectedly.", e);
        }
    }

    private String toBase64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private byte[] fromBase64(String text) {
        try {
            return Base64.getDecoder().decode(text);
        } catch (IllegalArgumentException notBase64) {
            throw new EncryptionException();
        }
    }
}
