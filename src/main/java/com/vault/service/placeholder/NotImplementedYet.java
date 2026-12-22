package com.vault.service.placeholder;

import com.vault.exception.VaultException;

final class NotImplementedYet {
    private NotImplementedYet() { }

    static VaultException exceptionFor(String feature) {
        return new VaultException(feature + " is not implemented yet.");
    }
}
