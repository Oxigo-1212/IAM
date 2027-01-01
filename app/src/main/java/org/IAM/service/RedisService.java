package org.IAM.service;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;

import org.IAM.config.PasswordResetProperties;
import org.IAM.config.RefreshTokenProperties;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.IAM.exceptions.TooManyPasswordAttemptsException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.google.common.hash.Hashing;

@Service
public class RedisService {
	private static final String RESET_CODE = "reset:code:";
	private static final String RESET_ATTEMPTS = "reset:attempts:";

	private final PasswordResetProperties passwordResetProperties;
	private final PasswordEncoder passwordEncoder;
	private final StringRedisTemplate redisTemplate;
	private final RefreshTokenProperties refreshTokenProperties;
	private final RefreshTokenService refreshTokenService;

	public RedisService(StringRedisTemplate redisTemplate, RefreshTokenProperties refreshTokenProperties,
			RefreshTokenService refreshTokenService, PasswordEncoder passwordEncoder, PasswordResetProperties passwordResetProperties) {
		this.passwordResetProperties = passwordResetProperties;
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

	public void checkPasswordResetRequestLimit(String normalizedEmail) {
		String emailHash = Hashing.sha256().hashString(normalizedEmail, StandardCharsets.UTF_8).toString();
		String cooldown = "reset:request-cooldown:" + emailHash;
		String requests = "reset:request-count:" + emailHash;
		if (Boolean.TRUE.equals(redisTemplate.hasKey(cooldown))) {
			throw new TooManyPasswordAttemptsException();
		}
		if (countResetAttempt(requests, passwordResetProperties.requestCooldown()) > passwordResetProperties.requestLimit()) {
			startCooldown(requests, cooldown, passwordResetProperties.requestCooldown());
		}
	}

	private void startCooldown(String counter, String cooldown, Duration duration) {
		redisTemplate.opsForValue().setIfAbsent(cooldown, "1", duration);
		redisTemplate.delete(counter);
		throw new TooManyPasswordAttemptsException();
	}

	private long countResetAttempt(String key, Duration window) {
		Long count = redisTemplate.opsForValue().increment(key);
		if (count == null) {
			throw new TooManyPasswordAttemptsException();
		}
		if (count == 1) {
			redisTemplate.expire(key, window);
		}
		return count;
	}

	public void saveResetCode(UUID userId, String code) {
		redisTemplate.opsForValue().set(RESET_CODE + userId, passwordEncoder.encode(code), passwordResetProperties.codeTtl());
	}

	public boolean verifyAndConsumeResetCode(UUID userId, String code) {
		String cooldown = "reset:verification-cooldown:" + userId;
		if (Boolean.TRUE.equals(redisTemplate.hasKey(cooldown))) {
			throw new TooManyPasswordAttemptsException();
		}
		String codeKey = RESET_CODE + userId;
		String attemptsKey = RESET_ATTEMPTS + userId;
		var values = redisTemplate.opsForValue();
		String codeHash = values.get(codeKey);
		if (codeHash == null) {
			return false;
		}

		long attempt = countResetAttempt(attemptsKey, passwordResetProperties.codeTtl());
		if (attempt > passwordResetProperties.verificationLimit()) {
			throw new TooManyPasswordAttemptsException();
		}
		if (!passwordEncoder.matches(code, codeHash)) {
			if (attempt == passwordResetProperties.verificationLimit()) {
				startCooldown(attemptsKey, cooldown, passwordResetProperties.verificationCooldown());
			}
			return false;
		}

		// Only the first request that consumes the verified hash can reset the password.
		if (!codeHash.equals(values.getAndDelete(codeKey))) {
			return false;
		}
		redisTemplate.delete(attemptsKey);
		return true;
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
		return userIds != null && userIds.contains(userId);
	}
}
