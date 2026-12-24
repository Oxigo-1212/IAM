package org.IAM.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

import org.IAM.config.RefreshTokenProperties;
import org.springframework.data.redis.core.script.DigestUtils;
import org.springframework.stereotype.Service;

@Service
public class RefreshTokenService {
	private final SecureRandom secureRandom;
	private final RefreshTokenProperties refreshTokenProperties;

	RefreshTokenService(RefreshTokenProperties refreshTokenProperties) {
		this.secureRandom = new SecureRandom();
		this.refreshTokenProperties = refreshTokenProperties;
	}

	public String generateRefreshToken() {
		byte[] bytes = new byte[32];
		secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	public String hashRefreshToken(String refreshToken) {
		try {
		   MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
			 return HexFormat.of().formatHex(messageDigest.digest(refreshToken.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException e){
			throw new IllegalStateException("SHA-256 is unavailable", e);
		}
	}
}
