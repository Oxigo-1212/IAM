package org.IAM.service;

import java.time.Duration;

import org.IAM.config.RefreshTokenProperties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class RefreshTokenServiceTest {

	@Test
	void rotationShouldPreserveSessionIdAndGenerateNewToken() {
		var refreshTokenService = new RefreshTokenService(new RefreshTokenProperties(Duration.ofDays(7)));
		String oldToken = refreshTokenService.generateRefreshToken();
		String sessionId = refreshTokenService.extractSessionId(oldToken);

		String newToken = refreshTokenService.generateRefreshToken(sessionId);

		assertNotEquals(oldToken, newToken);
		assertEquals(sessionId, refreshTokenService.extractSessionId(newToken));
	}
}
