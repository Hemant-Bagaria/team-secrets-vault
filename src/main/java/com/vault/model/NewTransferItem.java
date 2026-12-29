package com.vault.model;

public record NewTransferItem(long secretId, String senderWrappedKey, String wrappedKeyForReceiver) { }
