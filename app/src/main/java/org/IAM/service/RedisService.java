package org.IAM.service;

import java.time.Duration;
import java.util.Set;
import java.util.UUID;

import org.IAM.config.RefreshTokenProperties;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

@Service
public class RedisService {
	private final StringRedisTemplate redisTemplate;
	private final RefreshTokenProperties refreshTokenProperties;
	private final RefreshTokenService refreshTokenService;

	public RedisService(StringRedisTemplate redisTemplate, RefreshTokenProperties refreshTokenProperties, RefreshTokenService refreshTokenService) {
		this.redisTemplate = redisTemplate;
		this.refreshTokenProperties = refreshTokenProperties;
		this.refreshTokenService = refreshTokenService;
	}

	public UUID verify(String refreshToken) throws InvalidRefreshTokenException {
		String userId = redisTemplate.opsForValue().get(refreshTokenService.hashRefreshToken(refreshToken));
		if(userId == null) {
			throw new InvalidRefreshTokenException("Invalid token");
		}
		return UUID.fromString(userId);
	}

	public void set(String userId, String refreshToken) {
		String digest = refreshTokenService.hashRefreshToken(refreshToken);
		redisTemplate.opsForValue().set(digest, userId, refreshTokenProperties.ttl());
		redisTemplate.opsForSet().add(userId, digest);
		redisTemplate.expire(userId, refreshTokenProperties.ttl());
	}

	public boolean allowResetRequest(UUID userId) {
		return Boolean.TRUE.equals(redisTemplate.opsForValue()
			.setIfAbsent("reset:cooldown:" + userId, "1", Duration.ofMinutes(1)));
	}

	public void saveResetCode(UUID userId, String codeHash) {
		redisTemplate.opsForValue().set("reset:code:" + userId, codeHash, Duration.ofMinutes(10));
	}

	public void revoke(String refreshToken) {
		String digest = refreshTokenService.hashRefreshToken(refreshToken);
		// Only one concurrent refresh can claim this token.
		String userId = redisTemplate.opsForValue().getAndDelete(digest);
		if (userId == null) {
			throw new InvalidRefreshTokenException("Invalid token");
		}
		redisTemplate.opsForSet().remove(userId, digest);
	}

	public void revokeAll(UUID userId) {
		String key = userId.toString();
		Set<String> hashes = redisTemplate.opsForSet().members(key);
		if (hashes != null && !hashes.isEmpty()) {
			redisTemplate.delete(hashes);
		}
		redisTemplate.delete(key);
	}
}
