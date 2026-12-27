package com.vault.model;

public record NewTransferItem(long secretId, String wrappedKeyForReceiver) { }
