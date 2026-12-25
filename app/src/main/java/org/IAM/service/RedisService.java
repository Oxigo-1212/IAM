package org.IAM.service;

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

	// Prototype will be writing in Exception later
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
	}
}
