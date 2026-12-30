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
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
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
	private static final String FORGOT_PASSWORD_URL = "/api/v1/auth/forgot-password";
	private static final String RESET_PASSWORD_URL = "/api/v1/auth/reset-password";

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
	void logout_revokesAllSessionsForTheAuthenticatedUser() throws Exception {
		UUID id = UUID.randomUUID();
		mockMvc.perform(post("/api/v1/auth/logout").with(jwt().jwt(token -> token.subject(id.toString()))))
			.andExpect(status().isNoContent())
			.andExpect(content().string(""));
		verify(redisService).revokeAll(id);
	}

	@Test
	void logout_withoutAuthenticationLeavesSessionsUntouched() throws Exception {
		mockMvc.perform(post("/api/v1/auth/logout")).andExpect(status().isUnauthorized());
		verifyNoInteractions(redisService);
	}

	@Test
	void forgotPassword_whenValidEmailWithoutAuthentication_returnsAccepted() throws Exception {
		String body = """
				{
				  "email": "alice@example.com"
				}
				""";

		this.mockMvc.perform(post(FORGOT_PASSWORD_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isAccepted())
			.andExpect(content().string(""));

		verify(this.userService).forgotPassword("alice@example.com");
	}

	@Test
	void forgotPassword_whenMalformedEmail_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "invalid"
				}
				""";

		this.mockMvc.perform(post(FORGOT_PASSWORD_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void resetPassword_whenValidCodeWithoutJwt_returnsNoContent() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "code": "012345",
				  "newPassword": "NewPassword123!"
				}
				""";

		this.mockMvc.perform(post(RESET_PASSWORD_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isNoContent());

		verify(this.userService).resetPassword("alice@example.com", "012345", "NewPassword123!");
	}

	@Test
	void resetPassword_whenInvalidCode_returnsBadRequest() throws Exception {
		doThrow(new BadCredentialsException("Invalid or expired code"))
			.when(this.userService).resetPassword("alice@example.com", "000000", "NewPassword123!");

		String body = """
				{
				  "email": "alice@example.com",
				  "code": "000000",
				  "newPassword": "NewPassword123!"
				}
				""";

		this.mockMvc.perform(post(RESET_PASSWORD_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());
	}

	@Test
	void login_whenValidCredentials_returnsAccessTokenRefreshTokenAndBearerType() throws Exception {
		UUID userId = UUID.randomUUID();
		LoginRequest expectedRequest = new LoginRequest("alice@example.com", "Password123!");
		when(this.authService.login(expectedRequest)).thenReturn(userId);
		when(this.jwtService.issueAccessToken(eq(userId), anyString())).thenReturn("mock-jwt-token");
		when(this.refreshTokenService.generateRefreshToken(anyString())).thenReturn("mock-refresh-token");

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
			.andExpect(jsonPath("$.accessToken").value("mock-jwt-token"))
			.andExpect(jsonPath("$.refreshToken").value("mock-refresh-token"))
			.andExpect(jsonPath("$.tokenType").value("Bearer"));

		ArgumentCaptor<String> sessionIdCaptor = ArgumentCaptor.forClass(String.class);
		verify(refreshTokenService).generateRefreshToken(sessionIdCaptor.capture());
		String sessionId = sessionIdCaptor.getValue();
		verify(jwtService).issueAccessToken(userId, sessionId);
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
		String sessionId = UUID.randomUUID().toString();
		when(this.redisService.verifyUser("valid-token")).thenReturn(userId);
		when(refreshTokenService.extractSessionId("valid-token")).thenReturn(sessionId);
		when(refreshTokenService.generateRefreshToken(sessionId)).thenReturn("new-token");
		when(this.jwtService.issueAccessToken(userId, sessionId)).thenReturn("new-jwt");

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
		when(this.redisService.verifyUser(""))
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

		verify(this.redisService).verifyUser("");
		verifyNoInteractions(this.jwtService);
	}

	@Test
	void refresh_whenBlankRefreshToken_returnsUnauthorized() throws Exception {
		when(this.redisService.verifyUser("   "))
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

		verify(this.redisService).verifyUser("   ");
		verifyNoInteractions(this.jwtService);
	}

	@Test
	void refresh_whenUnknownRefreshToken_returnsUnauthorized() throws Exception {
		when(this.redisService.verifyUser("unknown-token"))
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

		verify(this.redisService).verifyUser("unknown-token");
		verifyNoInteractions(this.jwtService);
	}
}
