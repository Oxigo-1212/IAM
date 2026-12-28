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
		String digest = refreshTokenService.hashRefreshToken(refreshToken);
		String userId = redisTemplate.opsForValue().get(digest);
		if (userId == null) {
			String sessionId = refreshTokenService.extractSessionId(refreshToken);
			if (Boolean.TRUE.equals(redisTemplate.opsForSet().isMember(sessionId, digest))) {
				revokeSession(sessionId);
			}
			throw new InvalidRefreshTokenException("Invalid token");
		}
		return UUID.fromString(userId);
	}

	public void set(String userId, String refreshToken) {
		String sessionId = refreshTokenService.extractSessionId(refreshToken);
		String digest = refreshTokenService.hashRefreshToken(refreshToken);
		redisTemplate.opsForValue().set(digest, userId, refreshTokenProperties.ttl());
		redisTemplate.opsForSet().add(userId, sessionId);
		redisTemplate.expire(userId, refreshTokenProperties.ttl());
		redisTemplate.opsForSet().add(sessionId, digest);
		redisTemplate.expire(sessionId, refreshTokenProperties.ttl());
	}

	public boolean allowResetRequest(UUID userId) {
		var values = redisTemplate.opsForValue();
		String attempts = values.get("reset:attempts:" + userId);
		if (attempts != null && Long.parseLong(attempts) >= MAX_PASSWORD_RESET_VERIFICATION_ATTEMPTS) {
			return false;
		}
		return Boolean.TRUE.equals(values.setIfAbsent("reset:cooldown:" + userId, "1", Duration.ofMinutes(1)));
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
		if (!hashCode.equals(values.getAndDelete(codeKey))) {
			return false;
		}
		redisTemplate.delete(attemptsKey);
		return true;
	}

	public void revoke(String refreshToken) {
		String digest = refreshTokenService.hashRefreshToken(refreshToken);
		// Only one concurrent refresh can claim this token.
		if (redisTemplate.opsForValue().getAndDelete(digest) == null) {
			throw new InvalidRefreshTokenException("Invalid token");
		}
	}

	public void revokeSession(String sessionId) {
		Set<String> digests = redisTemplate.opsForSet().members(sessionId);
		if (digests == null || digests.isEmpty()) {
			return;
		}

		// Only active digests still map to the session owner.
		var userIds = redisTemplate.opsForValue().multiGet(digests);
		redisTemplate.delete(digests);
		redisTemplate.delete(sessionId);
		if (userIds != null) {
			for (String userId : userIds) {
				if (userId != null) {
					redisTemplate.opsForSet().remove(userId, sessionId);
					break;
				}
			}
		}
	}

	public void revokeAll(UUID userId) {
		String key = userId.toString();
		Set<String> sessionIds = redisTemplate.opsForSet().members(key);
		if (sessionIds != null) {
			sessionIds.forEach(this::revokeSession);
		}
		redisTemplate.delete(key);
	}

	public boolean isSessionActive(String userId, String sessionId){
		Set<String> digests = redisTemplate.opsForSet().members(sessionId);
		if (digests == null || digests.isEmpty()){
			return false;
		}
		var userIds = redisTemplate.opsForValue().multiGet(digests);
		return userIds != null && userIds.contains(userId.toString());
	}
}
