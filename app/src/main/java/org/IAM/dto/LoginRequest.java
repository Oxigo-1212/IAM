package org.IAM.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;


public record LoginRequest (
	@NotBlank @Email String email,
	@NotBlank @Pattern(regexp = "^[\\x20-\\x7E]+$") String password // enforce ASCII only
) {}
