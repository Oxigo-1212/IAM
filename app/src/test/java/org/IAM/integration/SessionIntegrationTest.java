package org.IAM.integration;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.Map;

import org.IAM.config.RefreshTokenProperties;
import org.IAM.service.RefreshTokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

class SessionIntegrationTest extends IntegrationTest {
	@Autowired RefreshTokenService refreshTokens;
	@Autowired RefreshTokenProperties properties;

	@Test
	void rotationKeepsHistoryAndReplayRevokesOnlyTheAffectedSession() throws Exception {
		register(email);
		var original = login(email, PASSWORD);
		var independent = login(email, PASSWORD);
		String owner = users.findByEmail(email).orElseThrow().getUserID().toString();
		String sid = refreshTokens.extractSessionId(original.refreshToken());
		String digest = refreshTokens.hashRefreshToken(original.refreshToken());
		assertThat(redis.opsForValue().get(digest)).isEqualTo(owner);
		assertThat(redis.opsForSet().members(owner)).contains(sid);
		assertThat(redis.opsForSet().members(sid)).containsExactly(digest);
		assertTtl(digest, properties.ttl());
		assertTtl(owner, properties.ttl());
		assertTtl(sid, properties.ttl());

		redis.expire(sid, Duration.ofSeconds(60));
		redis.expire(owner, Duration.ofSeconds(60));
		var replacement = tokens(refresh(original, 200));
		String nextDigest = refreshTokens.hashRefreshToken(replacement.refreshToken());
		assertThat(redis.hasKey(digest)).isFalse();
		assertThat(redis.opsForSet().members(sid)).containsExactlyInAnyOrder(digest, nextDigest);
		assertTtl(nextDigest, properties.ttl());
		assertTtl(owner, properties.ttl());
		assertTtl(sid, properties.ttl());
		profile(replacement, 200);

		refresh(original, 401);
		assertRevoked(replacement);
		assertThat(redis.hasKey(sid)).isFalse();
		profile(independent, 200);
		refresh(independent, 200);
	}

	@Test
	void logoutInvalidatesEverySessionForOneUser() throws Exception {
		String other = "other-" + email;
		register(email);
		register(other);
		var first = login(email, PASSWORD);
		var second = login(email, PASSWORD);
		var unrelated = login(other, PASSWORD);
		request("POST", "/auth/logout", first.accessToken(), null, 204);
		request("POST", "/auth/logout", first.accessToken(), null, 401);
		assertRevoked(first);
		assertRevoked(second);
		profile(unrelated, 200);
		refresh(unrelated, 200);
	}

	@Test
	void expiredRefreshDigestInvalidatesTheSessionEvenWithAnUnexpiredJwt() throws Exception {
		register(email);
		var pair = login(email, PASSWORD);
		expire(refreshTokens.hashRefreshToken(pair.refreshToken()));
		assertRevoked(pair);
		post("/auth/refresh", Map.of(), 400);
	}
}
