package com.vault.service.placeholder;

import com.vault.service.NotificationService;
import java.util.List;

public class UnimplementedNotificationService implements NotificationService {
    @Override
    public List<String> loginSummary(long userId) {
        return List.of();
    }
}
