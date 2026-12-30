package org.IAM.service;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.UUID;

import org.IAM.config.RefreshTokenProperties;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RefreshTokenServiceTest {
	private final RefreshTokenService service = new RefreshTokenService(new RefreshTokenProperties(Duration.ofDays(7)));

	// POST /api/v1/auth/refresh
	@Test
	void rotation_changesTokenAndDigestButPreservesSession() {
		String session = UUID.randomUUID().toString();
		String first = service.generateRefreshToken(session);
		String second = service.generateRefreshToken(service.extractSessionId(first));

		assertNotEquals(first, second);
		assertEquals(session, service.extractSessionId(second));
		assertNotEquals(service.hashRefreshToken(first), service.hashRefreshToken(second));
	}

	@ParameterizedTest
	@ValueSource(strings = {"", "no-separator", ".suffix", "prefix.", "%%%.suffix", "YWJj.suffix"})
	void extractSessionId_rejectsMalformedTokens(String token) {
		assertThrows(InvalidRefreshTokenException.class, () -> service.extractSessionId(token));
	}

	// POST /api/v1/auth/login, POST /api/v1/auth/refresh, POST /api/v1/users/changePassword
	@Test
	void hashRefreshToken_returnsStableSha256Hex() {
		assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
			service.hashRefreshToken("abc"));
	}
}
