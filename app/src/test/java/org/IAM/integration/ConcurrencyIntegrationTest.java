package org.IAM.integration;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

class ConcurrencyIntegrationTest extends IntegrationTest {
	@Test
	void onlyOneRequestCanRotateTheSameRefreshToken() throws Exception {
		register(email);
		var session = login(email, PASSWORD);
		var body = Map.of("refreshToken", session.refreshToken());
		assertThat(race("/auth/refresh", body, body)).containsExactlyInAnyOrder(200, 401);
		refresh(session, 401);
	}

	@Test
	void simultaneousRequestsAtTheLimitCannotSendAnotherEmail() throws Exception {
		register(email);
		var body = Map.of("email", email);
		for (int i = 0; i < resetProperties.requestLimit(); i++) {
			post("/auth/forgot-password", body, 202);
		}
		assertThat(race("/auth/forgot-password", body, body)).containsExactly(429, 429);
		deliveredCode(resetProperties.requestLimit());
	}

	@Test
	void onlyThePasswordFromTheWinningResetAuthenticates() throws Exception {
		register(email);
		post("/auth/forgot-password", Map.of("email", email), 202);
		String code = deliveredCode(1);
		var passwords = List.of(NEW_PASSWORD, "OtherPassword789!");
		var statuses = race("/auth/reset-password",
			Map.of("email", email, "code", code, "newPassword", passwords.get(0)),
			Map.of("email", email, "code", code, "newPassword", passwords.get(1)));
		assertThat(statuses).containsOnlyOnce(204);
		int loser = 1 - statuses.indexOf(204);
		if (resetProperties.verificationLimit() == 1) {
			// The second request may arrive before or after the first consumes the code.
			assertThat(statuses.get(loser)).isIn(400, 429);
		} else {
			assertThat(statuses.get(loser)).isEqualTo(400);
		}
		login(email, passwords.get(statuses.indexOf(204)));
		post("/auth/login", Map.of("email", email, "password", passwords.get(loser)), 401);
	}

	private List<Integer> race(String path, Object first, Object second) throws Exception {
		var start = new CyclicBarrier(2);
		try (var workers = Executors.newVirtualThreadPerTaskExecutor()) {
			var results = List.of(first, second).stream().map(body -> workers.submit(() -> {
				start.await(5, TimeUnit.SECONDS);
				return send("POST", path, null, body).statusCode();
			})).toList();
			return List.of(results.get(0).get(20, TimeUnit.SECONDS), results.get(1).get(20, TimeUnit.SECONDS));
		}
	}
}
