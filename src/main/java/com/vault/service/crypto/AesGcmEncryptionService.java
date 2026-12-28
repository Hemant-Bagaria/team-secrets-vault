package com.vault.service.crypto;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.vault.exception.EncryptionException;
import com.vault.exception.VaultException;
import com.vault.service.EncryptionService;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class AesGcmEncryptionService implements EncryptionService {
    private static final String KEY_ALGORITHM = "AES";
    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_BITS = 256;
    private static final int NONCE_BYTES = 12;
    private static final int AUTHENTICATION_TAG_BITS = 128;
    private static final int AUTHENTICATION_TAG_BYTES = AUTHENTICATION_TAG_BITS / 8;

    @Override
    public SecretKey newSecretKey() {
        try {
            KeyGenerator generator = KeyGenerator.getInstance(KEY_ALGORITHM);
            generator.init(KEY_BITS);
            return generator.generateKey();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("AES is not available.", e);
        }
    }

    @Override
    public String encrypt(String plainText, SecretKey key) {
        requireInput(plainText, key);
        byte[] plainBytes = plainText.getBytes(UTF_8);
        try {
            return toBase64(encryptBytes(plainBytes, key));
        } finally {
            Arrays.fill(plainBytes, (byte) 0);
        }
    }

    @Override
    public String decrypt(String encryptedText, SecretKey key) {
        requireInput(encryptedText, key);
        byte[] plainBytes = decryptBytes(fromBase64(encryptedText), key);
        try {
            return new String(plainBytes, UTF_8);
        } finally {
            Arrays.fill(plainBytes, (byte) 0);
        }
    }

    @Override
    public String wrapKey(SecretKey keyToProtect, SecretKey wrappingKey) {
        if (keyToProtect == null || wrappingKey == null) {
            throw new VaultException("Both keys are required to wrap a key.");
        }
        byte[] keyBytes = keyToProtect.getEncoded();
        if (keyBytes == null) {
            throw new VaultException("The key to wrap must be exportable.");
        }
        try {
            return toBase64(encryptBytes(keyBytes, wrappingKey));
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    @Override
    public SecretKey unwrapKey(String wrappedKey, SecretKey wrappingKey) {
        requireInput(wrappedKey, wrappingKey);
        byte[] keyBytes = decryptBytes(fromBase64(wrappedKey), wrappingKey);
        try {
            return new SecretKeySpec(keyBytes, KEY_ALGORITHM);
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    private void requireInput(String text, SecretKey key) {
        if (text == null || key == null) {
            throw new VaultException("Text and a key are required.");
        }
    }

    private byte[] encryptBytes(byte[] plainBytes, SecretKey key) {
        byte[] nonce = RandomSource.bytes(NONCE_BYTES);
        Cipher cipher = newCipher(Cipher.ENCRYPT_MODE, key, nonce);
        return concatenate(nonce, finish(cipher, plainBytes));
    }

    private byte[] decryptBytes(byte[] nonceAndCipherBytes, SecretKey key) {
        if (nonceAndCipherBytes.length < NONCE_BYTES + AUTHENTICATION_TAG_BYTES) {
            throw new EncryptionException();
        }
        byte[] nonce = Arrays.copyOfRange(nonceAndCipherBytes, 0, NONCE_BYTES);
        byte[] cipherBytes = Arrays.copyOfRange(nonceAndCipherBytes, NONCE_BYTES, nonceAndCipherBytes.length);
        Cipher cipher = newCipher(Cipher.DECRYPT_MODE, key, nonce);
        return finish(cipher, cipherBytes);
    }

    private Cipher newCipher(int mode, SecretKey key, byte[] nonce) {
        try {
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(mode, key, new GCMParameterSpec(AUTHENTICATION_TAG_BITS, nonce));
            return cipher;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM could not be set up with the given key.", e);
        }
    }

    private byte[] finish(Cipher cipher, byte[] input) {
        try {
            return cipher.doFinal(input);
        } catch (AEADBadTagException wrongKeyOrChangedData) {
            throw new EncryptionException();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM failed unexpectedly.", e);
        }
    }

    private byte[] concatenate(byte[] first, byte[] second) {
        return ByteBuffer.allocate(first.length + second.length).put(first).put(second).array();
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
