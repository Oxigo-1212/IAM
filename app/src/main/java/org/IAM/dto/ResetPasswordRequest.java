package org.IAM.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record ResetPasswordRequest(
	@NotBlank @Email @Size(max = 255) String email,
	@NotBlank @Pattern(regexp = "[0-9]{6}") String code,
	@NotBlank @Size(min = 8, max = 72) @Pattern(regexp = "^[\\x20-\\x7E]+$") String newPassword
) {}
