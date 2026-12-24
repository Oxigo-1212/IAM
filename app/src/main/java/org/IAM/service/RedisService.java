package org.IAM.service;

import org.IAM.config.RefreshTokenProperties;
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

	public void set(String key, String value) {
		this.redisTemplate.opsForValue().set(key, this.refreshTokenService.hashRefreshToken(value), refreshTokenProperties.ttl());
	}
}
