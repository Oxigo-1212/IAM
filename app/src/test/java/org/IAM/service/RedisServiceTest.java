package org.IAM.service;

import java.time.Duration;

import org.IAM.config.RefreshTokenProperties;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RedisServiceTest {
	@Test
	void revokeRemovesTheDigestFromTheSessionSetAndRejectsReuse() {
		var redis = mock(StringRedisTemplate.class, RETURNS_DEEP_STUBS);
		var properties = new RefreshTokenProperties(Duration.ofDays(7));
		var tokens = new RefreshTokenService(properties);
		var service = new RedisService(redis, properties, tokens);
		String token = tokens.generateRefreshToken();
		String digest = tokens.hashRefreshToken(token);
		when(redis.opsForValue().getAndDelete(digest)).thenReturn("user").thenReturn(null);

		service.revoke(token);

		assertThrows(InvalidRefreshTokenException.class, () -> service.revoke(token));
		verify(redis.opsForSet()).remove("user", digest);
	}
}
