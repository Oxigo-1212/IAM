package org.IAM.dto;

import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;

import java.util.UUID;

import org.IAM.config.JwtConfig;
import org.IAM.config.SecurityConfig;
import org.IAM.controller.UsersController;
import org.IAM.service.JwtService;
import org.IAM.service.RedisService;
import org.IAM.service.RefreshTokenService;
import org.IAM.service.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(UsersController.class)
@Import({SecurityConfig.class, JwtConfig.class})
class UpdateProfileRequestValidationMvcTest {

	private static final String GET_PROFILE_URL = "/api/v1/users/me";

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

	@MockitoBean                                                                                                                                                      
	private UserDetailsService userDetailsService;                                                                                                                    

	@Test
	void updateProfile_rejectsFutureBirthDate() throws Exception {
		mockMvc.perform(patch(GET_PROFILE_URL)
				.with(jwt().jwt(token -> token.subject(UUID.randomUUID().toString())))
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
					{"dateOfBirth":"2999-01-01"}
					"""))
			.andExpect(status().isBadRequest());
		verifyNoInteractions(userService);
	}
}
