package org.IAM.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "iam.refresh-token")
public record RefreshTokenProperties(Duration ttl) {

	public RefreshTokenProperties {
		if (ttl == null || ttl.compareTo(Duration.ofSeconds(1)) < 0) {
			throw new IllegalArgumentException("iam.refresh-token.ttl must be at least one second");
		}
	}
}
