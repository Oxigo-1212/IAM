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
class RefreshRequestValidationMvcTest {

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
	void refresh_whenMissingRequestBody_returnsBadRequest() throws Exception {
		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void refresh_whenMissingRefreshToken_returnsBadRequest() throws Exception {
		String body = """
				{}
				""";

		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void refresh_whenNullRefreshToken_returnsBadRequest() throws Exception {
		String body = """
				{
				  "refreshToken": null
				}
				""";

		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}

	@Test
	void refresh_whenMalformedJson_returnsBadRequest() throws Exception {
		String body = """
				{
				  "refreshToken":
				""";

		this.mockMvc.perform(post(REFRESH_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.authService, this.jwtService, this.refreshTokenService, this.redisService);
	}
}
