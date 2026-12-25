package org.IAM.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import org.IAM.config.RefreshTokenProperties;
import org.hibernate.id.uuid.UuidVersion7Strategy;
import org.springframework.stereotype.Service;

@Service
public class RefreshTokenService {
	private final SecureRandom secureRandom;

	RefreshTokenService(RefreshTokenProperties refreshTokenProperties) {
		this.secureRandom = new SecureRandom();
	}

	// For login session
	public String generateRefreshToken() {
		UUID sessionId = UUID.randomUUID();
		String encodedSessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(sessionId.toString().getBytes(StandardCharsets.UTF_8));
		byte[] bytes = new byte[32];
		secureRandom.nextBytes(bytes);
		String encodedRandomBytes = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
		return encodedSessionId + "." + encodedRandomBytes;
	}
	// For refresh token
	public String generateRefreshToken(String sessionId) {
		String encodedSessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(sessionId.getBytes(StandardCharsets.UTF_8));
		byte[] bytes = new byte[32];
		secureRandom.nextBytes(bytes);
		String encodedRandomBytes = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
		return encodedSessionId + "." + encodedRandomBytes;
	}

	public String extractSessionId(String refreshToken) {
		String encodedSessionId = refreshToken.substring(0, refreshToken.indexOf('.'));
		return new String(Base64.getUrlDecoder().decode(encodedSessionId), StandardCharsets.UTF_8);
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
