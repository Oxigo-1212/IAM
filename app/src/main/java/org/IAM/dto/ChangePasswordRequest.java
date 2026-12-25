package org.IAM.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record ChangePasswordRequest(
	@NotBlank String oldPassword,
	@NotBlank @Size(min = 8, max = 72) @Pattern(regexp = "^[\\x20-\\x7E]+$") String newPassword
) {}
