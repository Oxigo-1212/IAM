package org.IAM.integration;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Locale;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

class AccountIntegrationTest extends IntegrationTest {
	@Test
	void registrationPersistsCredentialsAndLoginAuthenticatesTheProfile() throws Exception {
		register(email.toUpperCase(Locale.ROOT));
		var user = users.findByEmail(email).orElseThrow();
		assertThat(user.getPassword()).isNotEqualTo(PASSWORD);
		assertThat(encoder.matches(PASSWORD, user.getPassword())).isTrue();
		post("/users/register", Map.of("email", email, "password", NEW_PASSWORD), 409);
		post("/auth/login", Map.of("email", email, "password", NEW_PASSWORD), 401);
		post("/auth/login", Map.of("email", "missing@example.test", "password", PASSWORD), 401);

		var me = profile(login(email, PASSWORD), 200);
		assertThat(me.path("email").asString()).isEqualTo(email);
		assertThat(me.path("userId").asString()).isEqualTo(user.getUserID().toString());
		assertThat(me.has("password")).isFalse();
	}

	@Test
	void profileUpdatesPreserveOmittedFieldsAndStayWithTheCaller() throws Exception {
		String other = "other-" + email;
		register(email);
		register(other);
		var first = login(email, PASSWORD);
		var second = login(other, PASSWORD);
		request("PATCH", "/users/me", first.accessToken(), Map.of("fullName", "O'Connor", "address", "Jakarta"), 204);
		request("PATCH", "/users/me", first.accessToken(), Map.of("address", "Bandung"), 204);
		request("PATCH", "/users/me", first.accessToken(), Map.of("fullName", "x".repeat(256)), 400);
		var me = profile(first, 200);
		assertThat(me.path("fullName").asString()).isEqualTo("O'Connor");
		assertThat(me.path("address").asString()).isEqualTo("Bandung");
		var untouched = profile(second, 200);
		assertThat(untouched.path("email").asString()).isEqualTo(other);
		assertThat(untouched.path("fullName").isNull()).isTrue();
	}

	@Test
	void disabledUserCannotStartASession(@Autowired JdbcTemplate database) throws Exception {
		register(email);
		var id = users.findByEmail(email).orElseThrow().getUserID();
		assertThat(database.update("update users set is_active = false where email = ?", email)).isOne();
		post("/auth/login", Map.of("email", email, "password", PASSWORD), 401);
		assertThat(redis.hasKey(id.toString())).isFalse();
	}

	@Test
	void invalidRegistrationCreatesNoUser() throws Exception {
		post("/users/register", Map.of("email", email, "password", "short"), 400);
		assertThat(users.findByEmail(email)).isEmpty();
	}

	@Test
	void passwordChangeReplacesAllSessionsOnlyAfterVerifyingTheOldPassword() throws Exception {
		register(email);
		var first = login(email, PASSWORD);
		var second = login(email, PASSWORD);
		request("POST", "/users/changePassword", first.accessToken(),
			Map.of("oldPassword", "incorrect", "newPassword", NEW_PASSWORD), 400);
		profile(first, 200);
		profile(second, 200);

		var replacement = tokens(request("POST", "/users/changePassword", first.accessToken(),
			Map.of("oldPassword", PASSWORD, "newPassword", NEW_PASSWORD), 202));
		assertRevoked(first);
		assertRevoked(second);
		profile(replacement, 200);
		refresh(replacement, 200);
		post("/auth/login", Map.of("email", email, "password", PASSWORD), 401);
		login(email, NEW_PASSWORD);
	}
}
