package org.IAM.dto;

import org.IAM.controller.UsersController;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.IAM.service.JwtService;
import org.IAM.service.RedisService;
import org.IAM.service.RefreshTokenService;
import org.IAM.service.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(UsersController.class)
class RegisterRequestValidationMvcTest {

	private static final String REGISTER_URL = "/api/v1/users/register";

	@Autowired
	private MockMvc mockMvc;

	@MockitoBean
	private UserService userService;

	@MockitoBean
	private RedisService redisService;

	@MockitoBean
	private RefreshTokenService refreshTokenService;

	@MockitoBean
	private JwtService jwtService;

	@Test
	void register_withNullEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": null,
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withEmptyEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withBlankEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "   ",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withMissingEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withInvalidEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "invalid-email",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_with255CharacterEmail_returnsCreated() throws Exception {
		String email = "a".repeat(60) + "@" + ("b".repeat(63) + ".").repeat(3) + "io";
		RegisterRequest registerRequest = new RegisterRequest(email, "Password123!");
		String body = """
				{
				  "email": "%s",
				  "password": "Password123!"
				}
				""".formatted(email);

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isCreated())
			.andExpect(jsonPath("$.status").value(true));

		verify(this.userService).register(registerRequest);
	}

	@Test
	void register_with256CharacterEmail_returnsBadRequest() throws Exception {
		String email = "a".repeat(61) + "@" + ("b".repeat(63) + ".").repeat(3) + "io";
		String body = """
				{
				  "email": "%s",
				  "password": "Password123!"
				}
				""".formatted(email);

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withNullPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": null
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withEmptyPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": ""
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withBlankPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "        "
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withMissingPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_with7CharacterPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "abcdefg"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_with8CharacterPassword_returnsCreated() throws Exception {
		RegisterRequest registerRequest = new RegisterRequest("alice@example.com", " abcdef~");
		String body = """
				{
				  "email": "alice@example.com",
				  "password": " abcdef~"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isCreated())
			.andExpect(jsonPath("$.status").value(true));

		verify(this.userService).register(registerRequest);
	}

	@Test
	void register_with72CharacterPassword_returnsCreated() throws Exception {
		String password = "a".repeat(72);
		RegisterRequest registerRequest = new RegisterRequest("alice@example.com", password);
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "%s"
				}
				""".formatted(password);

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isCreated())
			.andExpect(jsonPath("$.status").value(true));

		verify(this.userService).register(registerRequest);
	}

	@Test
	void register_with73CharacterPassword_returnsBadRequest() throws Exception {
		String password = "a".repeat(73);
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "%s"
				}
				""".formatted(password);

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withNonAsciiPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "Pässword123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void register_withControlCharacterInPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "Password\\t123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}
}
