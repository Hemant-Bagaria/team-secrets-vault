package com.vault.service.transfer;

import com.vault.exception.VaultException;
import com.vault.model.AuditAction;
import com.vault.model.NewTransferItem;
import com.vault.model.OwnershipTransfer;
import com.vault.model.PendingTransferView;
import com.vault.model.Secret;
import com.vault.model.Session;
import com.vault.model.TransferStatus;
import com.vault.model.UserAccount;
import com.vault.repository.OwnershipTransferRepository;
import com.vault.repository.SecretRepository;
import com.vault.repository.UserRepository;
import com.vault.service.AsymmetricKeyService;
import com.vault.service.AuditService;
import com.vault.service.TransferService;
import java.security.PublicKey;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.crypto.SecretKey;

public class DefaultTransferService implements TransferService {
    private final OwnershipTransferRepository transfers;
    private final SecretRepository secrets;
    private final UserRepository users;
    private final AsymmetricKeyService asymmetricKeys;
    private final AuditService audit;
    private final Clock clock;

    public DefaultTransferService(OwnershipTransferRepository transfers, SecretRepository secrets,
                                  UserRepository users, AsymmetricKeyService asymmetricKeys, AuditService audit) {
        this(transfers, secrets, users, asymmetricKeys, audit, Clock.systemUTC());
    }

    public DefaultTransferService(OwnershipTransferRepository transfers, SecretRepository secrets,
                                  UserRepository users, AsymmetricKeyService asymmetricKeys,
                                  AuditService audit, Clock clock) {
        this.transfers = transfers;
        this.secrets = secrets;
        this.users = users;
        this.asymmetricKeys = asymmetricKeys;
        this.audit = audit;
        this.clock = clock;
    }

    @Override
    public void transferSecret(Session senderSession, long secretId, String receiverUsername) {
        long senderId = senderSession.user().id();
        Secret secret = requireOwnedSecret(senderId, secretId);
        UserAccount receiver = requireValidReceiver(senderId, receiverUsername);
        if (transfers.hasPendingTransferForSecret(secretId)) {
            throw new VaultException("This secret already has a pending transfer.");
        }
        PublicKey receiverKey = asymmetricKeys.decodePublicKey(receiver.credentials().publicKey());
        String wrappedForReceiver = wrapForReceiver(senderSession, secret, receiverKey);
        transfers.createSingle(secretId, senderId, receiver.id(), wrappedForReceiver);
        audit.record(senderId, AuditAction.TRANSFER_REQUESTED, secret);
    }

    @Override
    public void transferAllSecrets(Session senderSession, String receiverUsername) {
        long senderId = senderSession.user().id();
        UserAccount receiver = requireValidReceiver(senderId, receiverUsername);
        if (transfers.hasPendingBatchFromSender(senderId)) {
            throw new VaultException("You already have a pending 'transfer all' request.");
        }
        List<Secret> owned = secrets.findOwnedBy(senderId);
        if (owned.isEmpty()) {
            throw new VaultException("You do not own any secrets to transfer.");
        }
        for (Secret secret : owned) {
            if (transfers.hasPendingTransferForSecret(secret.id())) {
                throw new VaultException("Secret '" + secret.name() + "' already has a pending transfer.");
            }
        }
        PublicKey receiverKey = asymmetricKeys.decodePublicKey(receiver.credentials().publicKey());
        List<NewTransferItem> items = new ArrayList<>();
        for (Secret secret : owned) {
            items.add(new NewTransferItem(secret.id(), wrapForReceiver(senderSession, secret, receiverKey)));
        }
        String batchId = UUID.randomUUID().toString();
        transfers.createBatch(batchId, senderId, receiver.id(), items);
        for (Secret secret : owned) {
            audit.record(senderId, AuditAction.TRANSFER_REQUESTED, secret);
        }
    }

    @Override
    public List<PendingTransferView> pendingForReceiver(long userId) {
        return transfers.findPendingForReceiver(userId);
    }

    @Override
    public void accept(long receiverId, long transferId) {
        List<OwnershipTransfer> group = requirePendingGroupForReceiver(receiverId, transferId);
        List<Secret> affectedSecrets = new ArrayList<>();
        for (OwnershipTransfer transfer : group) {
            Secret secret = secrets.findById(transfer.secretId())
                    .orElseThrow(() -> new VaultException("A secret in this transfer no longer exists."));
            if (secrets.existsByOwnerAndName(receiverId, secret.name())) {
                throw new VaultException("You already own a secret named '" + secret.name() + "'.");
            }
            affectedSecrets.add(secret);
        }
        transfers.acceptTransfers(group, receiverId, now());
        for (Secret secret : affectedSecrets) {
            audit.record(receiverId, AuditAction.TRANSFER_ACCEPTED, secret);
        }
    }

    @Override
    public void reject(long receiverId, long transferId) {
        List<OwnershipTransfer> group = requirePendingGroupForReceiver(receiverId, transferId);
        transfers.rejectTransfers(group, now());
        for (OwnershipTransfer transfer : group) {
            secrets.findById(transfer.secretId())
                    .ifPresent(secret -> audit.record(receiverId, AuditAction.TRANSFER_REJECTED, secret));
        }
    }

    private List<OwnershipTransfer> requirePendingGroupForReceiver(long receiverId, long transferId) {
        OwnershipTransfer transfer = transfers.findById(transferId)
                .orElseThrow(() -> new VaultException("That transfer does not exist."));
        if (transfer.status() != TransferStatus.PENDING) {
            throw new VaultException("That transfer has already been decided.");
        }
        if (transfer.toUserId() != receiverId) {
            throw new VaultException("Only the intended receiver can respond to this transfer.");
        }
        if (transfer.batchId().isPresent()) {
            return transfers.findPendingByBatchId(transfer.batchId().get());
        }
        return List.of(transfer);
    }

    private Secret requireOwnedSecret(long senderId, long secretId) {
        Secret secret = secrets.findById(secretId)
                .orElseThrow(() -> new VaultException("That secret does not exist."));
        if (secret.ownerId() != senderId) {
            throw new VaultException("Only the owner can transfer a secret.");
        }
        return secret;
    }

    private UserAccount requireValidReceiver(long senderId, String receiverUsername) {
        String cleanUsername = receiverUsername == null ? "" : receiverUsername.trim();
        if (cleanUsername.isEmpty()) {
            throw new VaultException("Receiver username cannot be empty.");
        }
        UserAccount receiver = users.findByUsername(cleanUsername)
                .orElseThrow(() -> new VaultException("User '" + cleanUsername + "' does not exist."));
        if (receiver.id() == senderId) {
            throw new VaultException("You cannot transfer secrets to yourself.");
        }
        return receiver;
    }

    private String wrapForReceiver(Session senderSession, Secret secret, PublicKey receiverKey) {
        String senderWrapped = secrets.findWrappedKey(secret.id(), senderSession.user().id())
                .orElseThrow(() -> new VaultException("You do not have access to this secret."));
        SecretKey secretKey = asymmetricKeys.unwrapKey(senderWrapped, senderSession.privateKey());
        return asymmetricKeys.wrapKey(secretKey, receiverKey);
    }

    private LocalDateTime now() {
        return LocalDateTime.now(clock);
    }
}
