package com.vault.service;

import com.vault.model.PendingTransferView;
import com.vault.model.Session;
import java.util.List;

public interface TransferService {
    default boolean isAvailable() {
        return true;
    }

    void transferSecret(Session senderSession, long secretId, String receiverUsername);

    void transferAllSecrets(Session senderSession, String receiverUsername);

    List<PendingTransferView> pendingForReceiver(long userId);

    void accept(long receiverId, long transferId);

    void reject(long receiverId, long transferId);
}
