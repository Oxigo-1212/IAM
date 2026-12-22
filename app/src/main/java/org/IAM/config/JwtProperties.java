package org.IAM.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "iam.jwt")
public record JwtProperties(String issuer, Duration accessTokenTtl) {

	public JwtProperties {
		if (issuer == null || issuer.isBlank()) {
			throw new IllegalArgumentException("iam.jwt.issuer must not be blank");
		}
		if (accessTokenTtl == null || accessTokenTtl.compareTo(Duration.ofSeconds(1)) < 0) {
			throw new IllegalArgumentException("iam.jwt.access-token-ttl must be at least one second");
		}
	}
}
