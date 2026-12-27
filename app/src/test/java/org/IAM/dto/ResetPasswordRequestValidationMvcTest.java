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
class ResetPasswordRequestValidationMvcTest {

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
	void resetPassword_whenCodeIsInvalid_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "code": "abc",
				  "newPassword": "newPassword123"
				}
				""";

		this.mockMvc.perform(post(RESET_PASSWORD_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}

	@Test
	void resetPassword_whenPasswordIsTooShort_returnsBadRequest() throws Exception {
		String body = """
				{
				  "email": "alice@example.com",
				  "code": "123456",
				  "newPassword": "short"
				}
				""";

		this.mockMvc.perform(post(RESET_PASSWORD_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(this.userService);
	}
}
