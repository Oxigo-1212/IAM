package org.IAM.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.google.common.hash.Hashing;

class PasswordResetIntegrationTest extends IntegrationTest {
	@Test
	void firstRequestSetsCounterTtl() throws Exception {
		forgot(email);
		String hash = Hashing.sha256().hashString(email, StandardCharsets.UTF_8).toString();
		assertTtl("reset:request-count:" + hash, resetProperties.requestCooldown());
	}

	@Test
	void requestsOverLimitAreBlockedForRegisteredAndUnknownAddresses() throws Exception {
		String unknown = "unknown-" + email;
		for (int i = 0; i < resetProperties.requestLimit(); i++) {
			forgot(unknown);
		}
		assertRequestLimited(unknown.toUpperCase(Locale.ROOT));
		verifyNoInteractions(mail);

		register(email);
		for (int i = 0; i < resetProperties.requestLimit(); i++) {
			forgot(email);
		}
		assertRequestLimited(email.toUpperCase(Locale.ROOT));
		deliveredCode(resetProperties.requestLimit());
	}

	private void assertRequestLimited(String address) throws Exception {
		var response = send("POST", "/auth/forgot-password", null, Map.of("email", address));
		assertThat(response.statusCode()).isEqualTo(429);
		assertThat(response.body()).isEmpty();
		assertThat(response.headers().firstValue("Retry-After")).isEmpty();
	}

	@Test
	void requestCooldownPreservesTheCodeAndRetriesDoNotExtendIt() throws Exception {
		register(email);
		String hash = Hashing.sha256().hashString(email, StandardCharsets.UTF_8).toString();
		String requests = "reset:request-count:" + hash;
		String cooldown = "reset:request-cooldown:" + hash;
		for (int i = 0; i < resetProperties.requestLimit(); i++) {
			forgot(email);
		}
		String lastCode = deliveredCode(resetProperties.requestLimit());
		var id = users.findByEmail(email).orElseThrow().getUserID();
		assertRequestLimited(email);
		assertTtl(cooldown, resetProperties.requestCooldown());
		assertThat(redis.hasKey(requests)).isFalse();
		assertThat(redis.hasKey("reset:code:" + id)).isTrue();
		assertThat(redis.hasKey("reset:verification-cooldown:" + id)).isFalse();
		reset(lastCode, 204);
		Duration remaining = resetProperties.requestCooldown().dividedBy(2);
		redis.expire(cooldown, remaining);
		assertRequestLimited(email);
		assertTtl(cooldown, remaining);
		deliveredCode(resetProperties.requestLimit());
		expire(cooldown);
		forgot(email);
		deliveredCode(resetProperties.requestLimit() + 1);
		assertThat(redis.opsForValue().get(requests)).isEqualTo("1");
	}

	@Test
	void unknownEmailGetsNoMailAndReplacementCodeWorksOnce() throws Exception {
		forgot("unknown-" + email);
		verifyNoInteractions(mail);
		register(email);
		var session = login(email, PASSWORD);
		String id = users.findByEmail(email).orElseThrow().getUserID().toString();
		forgot(email);
		String first = deliveredCode(1);
		assertTtl("reset:code:" + id, resetProperties.codeTtl());
		String hash = redis.opsForValue().get("reset:code:" + id);
		assertThat(hash).isNotEqualTo(first);
		assertThat(encoder.matches(first, hash)).isTrue();

		String emailHash = Hashing.sha256().hashString(email, StandardCharsets.UTF_8).toString();
		expire("reset:request-count:" + emailHash);
		forgot(email);
		String current = deliveredCode(2);
		if (!first.equals(current)) {
			assertThat(encoder.matches(first, redis.opsForValue().get("reset:code:" + id))).isFalse();
		}
		reset(current, 204);
		reset(current, 400);
		assertRevoked(session);
		post("/auth/login", Map.of("email", email, "password", PASSWORD), 401);
		login(email, NEW_PASSWORD);
	}

	@Test
	void verificationCooldownClearsOnlyAttemptsAndSameCodeWorksAfterExpiry() throws Exception {
		register(email);
		forgot(email);
		String code = deliveredCode(1);
		String wrong = code.equals("000000") ? "000001" : "000000";
		var id = users.findByEmail(email).orElseThrow().getUserID();
		String key = "reset:attempts:" + id;
		String storedHash = redis.opsForValue().get("reset:code:" + id);
		for (int attempt = 1; attempt < resetProperties.verificationLimit(); attempt++) {
			reset(wrong, 400);
			assertThat(redis.opsForValue().get(key)).isEqualTo(String.valueOf(attempt));
			assertTtl(key, resetProperties.codeTtl());
		}
		reset(wrong, 429);
		String cooldown = "reset:verification-cooldown:" + id;
		assertTtl(cooldown, resetProperties.verificationCooldown());
		assertThat(redis.hasKey(key)).isFalse();
		assertThat(redis.opsForValue().get("reset:code:" + id)).isNotNull().isEqualTo(storedHash);
		reset(code, 429);
		login(email, PASSWORD);
		expire(cooldown);
		reset(code, 204);
	}

	@Test
	void expiredResetCodeLeavesThePasswordUnchanged() throws Exception {
		register(email);
		forgot(email);
		String code = deliveredCode(1);
		expire("reset:code:" + users.findByEmail(email).orElseThrow().getUserID());
		reset(code, 400);
		login(email, PASSWORD);
	}

	private void forgot(String address) throws Exception {
		var response = send("POST", "/auth/forgot-password", null, Map.of("email", address));
		assertThat(response.statusCode()).isEqualTo(202);
		assertThat(response.body()).isEmpty();
	}

	private void reset(String code, int status) throws Exception {
		post("/auth/reset-password", Map.of("email", email, "code", code, "newPassword", NEW_PASSWORD), status);
	}
}
