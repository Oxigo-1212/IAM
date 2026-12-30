package org.IAM.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "iam.password-reset")
public record PasswordResetProperties(int requestLimit, Duration requestCooldown,
		int verificationLimit, Duration verificationCooldown, Duration codeTtl) {

	public PasswordResetProperties {
		if (requestLimit < 1 || verificationLimit < 1) {
			throw new IllegalArgumentException("Password reset limits must be positive");
		}
		requireDuration("request-cooldown", requestCooldown);
		requireDuration("verification-cooldown", verificationCooldown);
		requireDuration("code-ttl", codeTtl);
	}

	private static void requireDuration(String name, Duration value) {
		if (value == null || value.compareTo(Duration.ofSeconds(1)) < 0) {
			throw new IllegalArgumentException("iam.password-reset." + name + " must be at least one second");
		}
	}
}
