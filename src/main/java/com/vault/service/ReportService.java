package com.vault.service;

import com.vault.model.ActivitySummary;
import com.vault.model.ExpiringSecretReportRow;
import com.vault.model.SecretSummary;
import java.util.List;

public interface ReportService {
    List<ExpiringSecretReportRow> expiringSoon(long userId);

    List<SecretSummary> myAccess(long userId);

    ActivitySummary activitySummary(long userId);
}
