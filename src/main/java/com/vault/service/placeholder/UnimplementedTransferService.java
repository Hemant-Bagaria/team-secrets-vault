package com.vault.service.placeholder;

import com.vault.model.PendingTransferView;
import com.vault.service.TransferService;
import java.util.List;

public class UnimplementedTransferService implements TransferService {
    @Override
    public boolean isAvailable() {
        return false;
    }

    @Override
    public void transferSecret(long senderId, long secretId, String receiverUsername) {
        throw NotImplementedYet.exceptionFor("Ownership transfer");
    }

    @Override
    public void transferAllSecrets(long senderId, String receiverUsername) {
        throw NotImplementedYet.exceptionFor("Transferring all secrets");
    }

    @Override
    public List<PendingTransferView> pendingForReceiver(long userId) {
        return List.of();
    }

    @Override
    public void accept(long receiverId, long transferId) {
        throw NotImplementedYet.exceptionFor("Accepting transfers");
    }

    @Override
    public void reject(long receiverId, long transferId) {
        throw NotImplementedYet.exceptionFor("Rejecting transfers");
    }
}
