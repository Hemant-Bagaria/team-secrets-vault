package com.vault.service;

import com.vault.model.PendingTransferView;
import java.util.List;

public interface TransferService {
    default boolean isAvailable() {
        return true;
    }

    void transferSecret(long senderId, long secretId, String receiverUsername);

    void transferAllSecrets(long senderId, String receiverUsername);

    List<PendingTransferView> pendingForReceiver(long userId);

    void accept(long receiverId, long transferId);

    void reject(long receiverId, long transferId);
}
