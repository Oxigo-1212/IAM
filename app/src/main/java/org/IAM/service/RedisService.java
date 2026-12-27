package org.IAM.service;

import java.time.Duration;
import java.util.Set;
import java.util.UUID;

import org.IAM.config.RefreshTokenProperties;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class RedisService {
	private static final Duration PASSWORD_RESET_CODE_TTL = Duration.ofMinutes(10);
	private static final int MAX_PASSWORD_RESET_VERIFICATION_ATTEMPTS = 5;
	private final PasswordEncoder passwordEncoder;
	private final StringRedisTemplate redisTemplate;
	private final RefreshTokenProperties refreshTokenProperties;
	private final RefreshTokenService refreshTokenService;

	public RedisService(StringRedisTemplate redisTemplate, RefreshTokenProperties refreshTokenProperties,
			RefreshTokenService refreshTokenService, PasswordEncoder passwordEncoder) {
		this.passwordEncoder = passwordEncoder;
		this.redisTemplate = redisTemplate;
		this.refreshTokenProperties = refreshTokenProperties;
		this.refreshTokenService = refreshTokenService;
	}

	public UUID verifyUser(String refreshToken) throws InvalidRefreshTokenException {
		String userId = redisTemplate.opsForValue().get(refreshTokenService.hashRefreshToken(refreshToken));
		if(userId == null) {
			throw new InvalidRefreshTokenException("Invalid token");
		}
		return UUID.fromString(userId);
	}

	public void set(String key, String refreshToken) {
		String digest = refreshTokenService.hashRefreshToken(refreshToken);
		redisTemplate.opsForValue().set(digest, key, refreshTokenProperties.ttl());
		redisTemplate.opsForSet().add(key, digest);
		redisTemplate.expire(key, refreshTokenProperties.ttl());
	}

	public boolean allowResetRequest(UUID userId) {
		return Boolean.TRUE.equals(redisTemplate.opsForValue()
			.setIfAbsent("reset:cooldown:" + userId, "1", Duration.ofMinutes(1)));
	}

	public void saveResetCode(UUID userId, String code) {
		redisTemplate.opsForValue().set("reset:code:" + userId, passwordEncoder.encode(code), PASSWORD_RESET_CODE_TTL);
		redisTemplate.delete("reset:attempts:" + userId);
	}

	public boolean verifyAndConsumeResetCode(UUID userId, String code) {
		String codeKey = "reset:code:" + userId;
		String attemptsKey = "reset:attempts:" + userId;
		var values = redisTemplate.opsForValue();
		String hashCode = values.get(codeKey);
		if (hashCode == null) { return false;
		}

		Long attempts = values.increment(attemptsKey);
		if (attempts == null || attempts > MAX_PASSWORD_RESET_VERIFICATION_ATTEMPTS) {
			return false;
		}
		if (attempts == 1) {
			redisTemplate.expire(attemptsKey, PASSWORD_RESET_CODE_TTL);
		}
		if (!passwordEncoder.matches(code, hashCode)) {
			return false;
		}

		// Only the first request that consumes the verified hash can reset the password.
		return hashCode.equals(values.getAndDelete(codeKey));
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
