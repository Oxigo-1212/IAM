package org.IAM.controller;

import java.util.UUID;

import org.IAM.config.JwtConfig;
import org.IAM.config.SecurityConfig;
import org.IAM.dto.LoginRequest;
import org.IAM.service.AuthService;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AuthController.class)
@Import({ SecurityConfig.class, JwtConfig.class })
class AuthControllerMvcTest {

	private static final String LOGIN_URL = "/api/v1/auth/login";

	@Autowired
	private MockMvc mockMvc;

	@MockitoBean
	private AuthService authService;

	@MockitoBean
	private JwtService jwtService;

	@MockitoBean
	private RefreshTokenService refreshTokenService;

	@MockitoBean
	private RedisService redisService;

	@MockitoBean
	private UserDetailsService userDetailsService;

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
}
