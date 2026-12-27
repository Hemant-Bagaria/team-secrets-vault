package com.vault.model;

import java.util.Map;

public record ActivitySummary(long totalEntries, Map<String, Long> countByAction) { }
