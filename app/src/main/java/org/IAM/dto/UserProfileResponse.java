package org.IAM.dto;

import java.time.LocalDate;
import java.util.UUID;

public record UserProfileResponse(
		UUID userId,
		String email,
		String fullName,
		String phoneNumber,
		String address,
		LocalDate dateOfBirth,
		String avatarUrl) {
}
