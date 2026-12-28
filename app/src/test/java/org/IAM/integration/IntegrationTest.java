package org.IAM.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import org.IAM.config.PasswordResetProperties;
import org.IAM.repositories.UserRepository;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
	"spring.flyway.enabled=false", "spring.jpa.hibernate.ddl-auto=create-drop",
	"app.mail.from=iam@example.test"
})
@Import(IntegrationTest.Containers.class)
abstract class IntegrationTest {
	@TestConfiguration(proxyBeanMethods = false)
	static class Containers {
		@Bean
		@ServiceConnection
		PostgreSQLContainer postgres() {
			return new PostgreSQLContainer("postgres:16-alpine");
		}

		@Bean
		@ServiceConnection(name = "redis")
		GenericContainer<?> redisContainer() {
			return new GenericContainer<>("redis:7-alpine").withExposedPorts(6379);
		}
	}

	static final String PASSWORD = "Password123!";
	static final String NEW_PASSWORD = "NewPassword456!";
	private static final HttpClient CLIENT = HttpClient.newBuilder()
		.connectTimeout(Duration.ofSeconds(5)).build();

	@Value("${local.server.port}") int port;
	@Autowired ObjectMapper json;
	@Autowired UserRepository users;
	@Autowired PasswordResetProperties resetProperties;
	@Autowired PasswordEncoder encoder;
	@Autowired StringRedisTemplate redis;
	@MockitoBean JavaMailSender mail;

	final String email = UUID.randomUUID() + "@example.test";

	record Tokens(String accessToken, String refreshToken) {}

	HttpResponse<String> send(String method, String path, String bearer, Object body) throws Exception {
		var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1" + path))
			.timeout(Duration.ofSeconds(10));
		if (bearer != null) {
			request.header("Authorization", "Bearer " + bearer);
		}
		if (body != null) {
			request.header("Content-Type", "application/json");
		}
		request.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
			: HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)));
		return CLIENT.send(request.build(), HttpResponse.BodyHandlers.ofString());
	}

	JsonNode request(String method, String path, String bearer, Object body, int status) throws Exception {
		var response = send(method, path, bearer, body);
		assertThat(response.statusCode()).as("%s %s", method, path).isEqualTo(status);
		if (status == 204 || (path.equals("/users/register") && (status == 202 || status == 409))) {
			assertThat(response.body()).isEmpty();
		}
		return json.readTree(response.body());
	}

	JsonNode post(String path, Object body, int status) throws Exception {
		return request("POST", path, null, body, status);
	}

	void register(String address) throws Exception {
		post("/users/register", Map.of("email", address, "password", PASSWORD), 202);
	}

	Tokens login(String address, String password) throws Exception {
		var result = post("/auth/login", Map.of("email", address, "password", password), 200);
		assertThat(result.path("tokenType").asString()).isEqualTo("Bearer");
		return tokens(result);
	}

	Tokens tokens(JsonNode result) {
		var pair = new Tokens(result.path("accessToken").asString(), result.path("refreshToken").asString());
		assertThat(pair.accessToken()).isNotBlank();
		assertThat(pair.refreshToken()).isNotBlank();
		return pair;
	}

	JsonNode profile(Tokens pair, int status) throws Exception {
		return request("GET", "/users/me", pair.accessToken(), null, status);
	}

	JsonNode refresh(Tokens pair, int status) throws Exception {
		return post("/auth/refresh", Map.of("refreshToken", pair.refreshToken()), status);
	}

	void assertRevoked(Tokens pair) throws Exception {
		profile(pair, 401);
		refresh(pair, 401);
	}

	void assertTtl(String key, Duration expected) {
		assertThat(redis.getExpire(key)).isBetween(expected.toSeconds() - 10, expected.toSeconds());
	}

	void expire(String key) {
		assertThat(redis.expire(key, Duration.ZERO)).isTrue();
		assertThat(redis.hasKey(key)).isFalse();
	}

	String deliveredCode(int count) {
		var messages = ArgumentCaptor.forClass(SimpleMailMessage.class);
		verify(mail, times(count)).send(messages.capture());
		var message = messages.getValue();
		assertThat(message.getTo()).containsExactly(email);
		var match = Pattern.compile("\\b[0-9]{6}\\b").matcher(message.getText());
		assertThat(match.find()).isTrue();
		return match.group();
	}
}
