package org.IAM.service;

import java.time.Instant;
import java.util.UUID;

import org.IAM.config.JwtProperties;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

	private static final JwsHeader ACCESS_TOKEN_HEADER = JwsHeader.with(MacAlgorithm.HS256).build();

	private final JwtEncoder jwtEncoder;
	private final JwtProperties properties;

	public JwtService(JwtEncoder jwtEncoder, JwtProperties properties) {
		this.jwtEncoder = jwtEncoder;
		this.properties = properties;
	}

	public String issueAccessToken(UUID userId, String sessionId) {
		Instant issuedAt = Instant.now();
		JwtClaimsSet claims = JwtClaimsSet.builder()
			.issuer(properties.issuer())
			.subject(userId.toString())
			.claim("sid", sessionId)
			.issuedAt(issuedAt) // For development only
			.expiresAt(issuedAt.plus(properties.accessTokenTtl()))
			.build();
		return this.jwtEncoder.encode(JwtEncoderParameters.from(ACCESS_TOKEN_HEADER, claims)).getTokenValue();
	}
}
