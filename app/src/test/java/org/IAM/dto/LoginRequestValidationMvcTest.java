package org.IAM.dto;

import org.IAM.controller.AuthController;
import org.IAM.config.JwtConfig;
import org.IAM.config.SecurityConfig;
import org.IAM.service.AuthService;
import org.IAM.service.UserService;
import org.IAM.service.JwtService;
import org.IAM.service.RedisService;
import org.IAM.service.RefreshTokenService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AuthController.class)
@Import({ SecurityConfig.class, JwtConfig.class })
class LoginRequestValidationMvcTest {

	private static final String LOGIN_URL = "/api/v1/auth/login";

	@Autowired
	private MockMvc mockMvc;

	@MockitoBean
	private AuthService authService;

	@MockitoBean
	private UserService userService;

	@MockitoBean
	private JwtService jwtService;

	@MockitoBean
	private RefreshTokenService refreshTokenService;

	@MockitoBean
	private RedisService redisService;

	@MockitoBean
	private UserDetailsService userDetailsService;

	@Test
	void login_whenNullEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": null,
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenEmptyEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenBlankEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "   ",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenMissingEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenInvalidEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "invalid-email",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenNullPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": null
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenEmptyPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": ""
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenBlankPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "        "
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenMissingPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenNonAsciiPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "Pässword123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void login_whenControlCharacterInPassword_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "Password\\t123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}
}
