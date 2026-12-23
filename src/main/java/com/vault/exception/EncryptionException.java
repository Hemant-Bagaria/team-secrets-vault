package com.vault.exception;

public class EncryptionException extends VaultException {
    public EncryptionException() {
        super("The data could not be decrypted: the key is wrong or the data was changed.");
    }
}
