package org.IAM.controller;

import java.util.UUID;

import org.IAM.config.JwtConfig;
import org.IAM.config.SecurityConfig;
import org.IAM.dto.LoginRequest;
import org.IAM.exceptions.InvalidRefreshTokenException;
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
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AuthController.class)
@Import({ SecurityConfig.class, JwtConfig.class })
class AuthControllerMvcTest {

	private static final String LOGIN_URL = "/api/v1/auth/login";
	private static final String REFRESH_URL = "/api/v1/auth/refresh";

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
	void forgotPassword_acceptsEmailWithoutAuthentication() throws Exception {
		mockMvc.perform(post("/api/v1/auth/forgot-password")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
					{"email":"alice@example.com"}
					"""))
			.andExpect(status().isAccepted())
			.andExpect(content().string(""));
		verify(userService).forgotPassword("alice@example.com");
	}

	@Test
	void forgotPassword_rejectsMalformedEmail() throws Exception {
		mockMvc.perform(post("/api/v1/auth/forgot-password")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
					{"email":"invalid"}
					"""))
			.andExpect(status().isBadRequest());
		verifyNoInteractions(userService);
	}

	@Test
	void login_whenValidCredentials_returnsAccessTokenRefreshTokenAndBearerType() throws Exception {
		UUID userId = UUID.randomUUID();
		LoginRequest expectedRequest = new LoginRequest("alice@example.com", "Password123!");
		when(this.authService.login(expectedRequest)).thenReturn(userId);
		when(this.jwtService.issueAccessToken(userId)).thenReturn("mock-jwt-token");
		when(this.refreshTokenService.generateRefreshToken()).thenReturn("mock-refresh-token");

		String body = """
				{
				  "email": "alice@example.com",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.accesstoken").value("mock-jwt-token"))
			.andExpect(jsonPath("$.refreshToken").value("mock-refresh-token"))
			.andExpect(jsonPath("$.tokenType").value("Bearer"));

		verify(this.redisService).set(userId.toString(), "mock-refresh-token");
	}

	@Test
	void login_whenBadCredentials_returnsUnauthorized() throws Exception {
		LoginRequest expectedRequest = new LoginRequest("alice@example.com", "wrong-password");
		when(this.authService.login(expectedRequest))
			.thenThrow(new BadCredentialsException("Bad credentials"));

		String body = """
				{
				  "email": "alice@example.com",
				  "password": "wrong-password"
				}
				""";

		this.mockMvc.perform(post(LOGIN_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isUnauthorized());

		verifyNoInteractions(this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void refresh_whenValidRefreshToken_returnsRotatedTokens() throws Exception {
		UUID userId = UUID.randomUUID();
		when(this.redisService.verify("valid-token")).thenReturn(userId);
		when(refreshTokenService.extractSessionId("valid-token")).thenReturn("session");
		when(refreshTokenService.generateRefreshToken("session")).thenReturn("new-token");
		when(this.jwtService.issueAccessToken(userId)).thenReturn("new-jwt");

		String body = """
				{
				  "refreshToken": "valid-token"
				}
				""";

		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.accessToken").value("new-jwt"))
			.andExpect(jsonPath("$.refreshToken").value("new-token"));

		verify(redisService).set(userId.toString(), "new-token");
	}

	@Test
	void refresh_whenEmptyRefreshToken_returnsUnauthorized() throws Exception {
		when(this.redisService.verify(""))
			.thenThrow(new InvalidRefreshTokenException("Invalid token"));

		String body = """
				{
				  "refreshToken": ""
				}
				""";

		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isUnauthorized())
			.andExpect(content().string(""));

		verify(this.redisService).verify("");
		verifyNoInteractions(this.jwtService);
	}

	@Test
	void refresh_whenBlankRefreshToken_returnsUnauthorized() throws Exception {
		when(this.redisService.verify("   "))
			.thenThrow(new InvalidRefreshTokenException("Invalid token"));

		String body = """
				{
				  "refreshToken": "   "
				}
				""";

		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isUnauthorized())
			.andExpect(content().string(""));

		verify(this.redisService).verify("   ");
		verifyNoInteractions(this.jwtService);
	}

	@Test
	void refresh_whenUnknownRefreshToken_returnsUnauthorized() throws Exception {
		when(this.redisService.verify("unknown-token"))
			.thenThrow(new InvalidRefreshTokenException("Invalid token"));

		String body = """
				{
				  "refreshToken": "unknown-token"
				}
				""";

		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isUnauthorized())
			.andExpect(content().string(""));

		verify(this.redisService).verify("unknown-token");
		verifyNoInteractions(this.jwtService);
	}
}
