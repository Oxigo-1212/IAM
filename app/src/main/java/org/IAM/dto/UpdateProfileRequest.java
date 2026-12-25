package org.IAM.dto;

import java.time.LocalDate;

import jakarta.validation.constraints.Past;
import jakarta.validation.constraints.Size;

public record UpdateProfileRequest(
	@Size(max = 255) String fullName,
	@Size(max = 20) String phoneNumber,
	@Size(max = 500) String address,
	@Past LocalDate dateOfBirth,
	@Size(max = 500) String avatarUrl
) {}
