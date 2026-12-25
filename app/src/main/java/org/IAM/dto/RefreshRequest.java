package org.IAM.dto;

import jakarta.validation.constraints.NotNull;

public record RefreshRequest (@NotNull String refreshToken) {}
