package org.IAM.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import org.IAM.config.RefreshTokenProperties;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.springframework.stereotype.Service;

@Service
public class RefreshTokenService {
	private final SecureRandom secureRandom;

	RefreshTokenService(RefreshTokenProperties refreshTokenProperties) {
		this.secureRandom = new SecureRandom();
	}

	public String generateRefreshToken(String sessionId) {
		String encodedSessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(sessionId.getBytes(StandardCharsets.UTF_8));
		byte[] bytes = new byte[32];
		secureRandom.nextBytes(bytes);
		String encodedRandomBytes = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
		return encodedSessionId + "." + encodedRandomBytes;
	}

	public String extractSessionId(String refreshToken) {
		int separator = refreshToken.indexOf('.');
		if (separator <= 0 || separator == refreshToken.length() - 1) {
			throw new InvalidRefreshTokenException("Invalid token");
		}
		try {
			byte[] decoded = Base64.getUrlDecoder().decode(refreshToken.substring(0, separator));
			return UUID.fromString(new String(decoded, StandardCharsets.UTF_8)).toString();
		} catch (IllegalArgumentException ex) {
			throw new InvalidRefreshTokenException("Invalid token");
		}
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
