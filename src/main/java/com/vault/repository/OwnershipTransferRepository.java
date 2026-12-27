package com.vault.repository;

import com.vault.model.NewTransferItem;
import com.vault.model.OwnershipTransfer;
import com.vault.model.PendingTransferView;
import com.vault.model.TransferStatus;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface OwnershipTransferRepository {
    void createSingle(long secretId, long fromUserId, long toUserId, String wrappedKeyForReceiver);

    void createBatch(String batchId, long fromUserId, long toUserId, List<NewTransferItem> items);

    Optional<OwnershipTransfer> findById(long transferId);

    List<OwnershipTransfer> findPendingByBatchId(String batchId);

    boolean hasPendingTransferForSecret(long secretId);

    boolean hasPendingBatchFromSender(long senderId);

    List<PendingTransferView> findPendingForReceiver(long receiverId);

    void acceptTransfers(List<OwnershipTransfer> transfers, long receiverId, LocalDateTime respondedAt);

    void rejectTransfers(List<OwnershipTransfer> transfers, LocalDateTime respondedAt);

    List<OwnershipTransfer> findByStatus(TransferStatus status, long receiverId);
}
