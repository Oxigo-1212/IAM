package org.IAM.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.UUID;

import org.IAM.config.JwtConfig;
import org.IAM.config.JwtProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;

class JwtServiceTest {
	private final JwtConfig config = new JwtConfig(Base64.getEncoder().encodeToString(new byte[32]));
	private final RedisService redis = mock(RedisService.class);
	private final JwtDecoder decoder = config.jwtDecoder(redis);
	private final UUID userId = UUID.randomUUID();
	private final String sessionId = UUID.randomUUID().toString();

	// POST /api/v1/auth/login, POST /api/v1/auth/refresh, POST /api/v1/users/changePassword
	@ParameterizedTest
	@ValueSource(ints = {15, 2})
	void issueAccessToken_signsUserAndSessionClaimsWithConfiguredLifetime(int minutes) {
		var properties = new JwtProperties("https://issuer.example.com", Duration.ofMinutes(minutes));
		var service = new JwtService(config.jwtEncoder(), properties);
		when(redis.isSessionActive(userId.toString(), sessionId)).thenReturn(true);

		// JWT timestamps are serialized in whole seconds.
		Instant before = Instant.now().truncatedTo(ChronoUnit.SECONDS);
		String token = service.issueAccessToken(userId, sessionId);
		Instant after = Instant.now();

		var jwt = decoder.decode(token);
		assertEquals(properties.issuer(), jwt.getClaimAsString("iss"));
		assertEquals(userId.toString(), jwt.getSubject());
		assertEquals(sessionId, jwt.getClaimAsString("sid"));
		assertThat(jwt.getIssuedAt()).isBetween(before, after);
		assertEquals(properties.accessTokenTtl(), Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt()));
	}

	// GET and PATCH /api/v1/users/me, POST /api/v1/users/changePassword, POST /api/v1/auth/logout
	@Test
	void decode_afterSessionRevocation_rejectsPreviouslyAcceptedToken() {
		var properties = new JwtProperties("https://issuer.example.com", Duration.ofMinutes(15));
		var service = new JwtService(config.jwtEncoder(), properties);
		String token = service.issueAccessToken(userId, sessionId);
		when(redis.isSessionActive(userId.toString(), sessionId)).thenReturn(true);
		assertDoesNotThrow(() -> decoder.decode(token));

		when(redis.isSessionActive(userId.toString(), sessionId)).thenReturn(false);
		assertThrows(JwtValidationException.class, () -> decoder.decode(token));
	}
}
