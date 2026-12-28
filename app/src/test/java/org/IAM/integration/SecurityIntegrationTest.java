package org.IAM.integration;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.Map;

import javax.crypto.spec.SecretKeySpec;

import org.IAM.service.RefreshTokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;

class SecurityIntegrationTest extends IntegrationTest {
	@Autowired JwtEncoder signer;
	@Autowired RefreshTokenService refreshTokens;

	@Test
	void protectedRoutesRejectMissingMalformedExpiredAndIncorrectlySignedTokens() throws Exception {
		register(email);
		var pair = login(email, PASSWORD);
		String id = users.findByEmail(email).orElseThrow().getUserID().toString();
		String sid = refreshTokens.extractSessionId(pair.refreshToken());
		var otherSigner = NimbusJwtEncoder.withSecretKey(new SecretKeySpec(new byte[32], "HmacSHA256")).build();
		String expired = signedToken(signer, id, sid, Instant.now().minusSeconds(300));
		String wrongKey = signedToken(otherSigner, id, sid, Instant.now().plusSeconds(300));

		for (String bearer : new String[]{null, "malformed", expired, wrongKey}) {
			var response = send("GET", "/users/me", bearer, null);
			assertThat(response.statusCode()).isEqualTo(401);
			assertThat(response.headers().firstValue("WWW-Authenticate").orElseThrow()).startsWith("Bearer");
			request("PATCH", "/users/me", bearer, Map.of("fullName", "Unauthorized"), 401);
			request("POST", "/users/changePassword", bearer,
				Map.of("oldPassword", PASSWORD, "newPassword", NEW_PASSWORD), 401);
			request("POST", "/auth/logout", bearer, null, 401);
		}
		assertThat(profile(pair, 200).path("fullName").isNull()).isTrue();
		login(email, PASSWORD);
	}

	private String signedToken(JwtEncoder encoder, String id, String sid, Instant expiry) {
		var claims = JwtClaimsSet.builder().issuer("iam_service").subject(id)
			.claim("sid", sid).issuedAt(expiry.minusSeconds(600)).expiresAt(expiry).build();
		return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims))
			.getTokenValue();
	}
}
