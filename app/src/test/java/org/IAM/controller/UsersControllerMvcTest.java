package org.IAM.controller;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt; 

import java.time.LocalDate;
import java.util.UUID;

import static org.mockito.Mockito.when;

import org.IAM.config.JwtConfig;
import org.IAM.config.SecurityConfig;
import org.IAM.dto.RegisterRequest;
import org.IAM.dto.UpdateProfileRequest;
import org.IAM.dto.UserProfileResponse;
import org.IAM.service.JwtService;
import org.IAM.service.RedisService;
import org.IAM.service.RefreshTokenService;
import org.IAM.service.UserService;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;

@WebMvcTest(UsersController.class)
@Import({SecurityConfig.class, JwtConfig.class})
class UsersControllerMvcTest {

	private static final String REGISTER_URL = "/api/v1/users/register";
	private static final String GET_PROFILE_URL = "/api/v1/users/me";
	private static final String CHANGE_PASSWORD_URL = "/api/v1/users/changePassword";
	private static final String PASSWORD_BODY = """
		{"oldPassword":"Password123!", "newPassword":"Another123!"}
		""";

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
	void updateProfile_usesAuthenticatedUserAndAcceptsPartialInput() throws Exception {
		UUID userId = UUID.randomUUID();
		mockMvc.perform(patch(GET_PROFILE_URL)
				.with(jwt().jwt(token -> token.subject(userId.toString())))
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
					{"fullName":"Alice","phoneNumber":null}
					"""))
			.andExpect(status().isNoContent());

		verify(userService).updateProfile(userId, new UpdateProfileRequest("Alice", null, null, null, null));
	}

	@Test
	void updateProfile_requiresAuthentication() throws Exception {
		mockMvc.perform(patch(GET_PROFILE_URL).contentType(MediaType.APPLICATION_JSON).content("{}"))
			.andExpect(status().isUnauthorized());
		verifyNoInteractions(userService);
	}

	@Test
	void changePassword_replacesSessionsAfterSuccess() throws Exception {
		UUID userId = UUID.randomUUID();
		when(refreshTokenService.generateRefreshToken(anyString())).thenReturn("fresh-token");
		when(jwtService.issueAccessToken(eq(userId), anyString())).thenReturn("fresh-jwt");

		mockMvc.perform(post(CHANGE_PASSWORD_URL)
				.with(jwt().jwt(token -> token.subject(userId.toString())))
				.contentType(MediaType.APPLICATION_JSON).content(PASSWORD_BODY))
			.andExpect(status().isAccepted())
			.andExpect(jsonPath("$.accessToken").value("fresh-jwt"))
			.andExpect(jsonPath("$.refreshToken").value("fresh-token"));

		ArgumentCaptor<String> sessionIdCaptor = ArgumentCaptor.forClass(String.class);
		verify(refreshTokenService).generateRefreshToken(sessionIdCaptor.capture());
		String sessionId = sessionIdCaptor.getValue();
		verify(jwtService).issueAccessToken(userId, sessionId);
		var order = inOrder(userService, redisService);
		order.verify(userService).changePassword(userId, "Another123!", "Password123!");
		order.verify(redisService).revokeAll(userId);
		order.verify(redisService).set(userId.toString(), "fresh-token");
	}

	@Test
	void changePassword_wrongPasswordLeavesSessionsUntouched() throws Exception {
		UUID userId = UUID.randomUUID();
		doThrow(new BadCredentialsException("Incorrect password"))
			.when(userService).changePassword(userId, "Another123!", "Password123!");

		mockMvc.perform(post(CHANGE_PASSWORD_URL)
				.with(jwt().jwt(token -> token.subject(userId.toString())))
				.contentType(MediaType.APPLICATION_JSON).content(PASSWORD_BODY))
			.andExpect(status().isBadRequest());

		verifyNoInteractions(redisService, jwtService, refreshTokenService);
	}

	@Test
	void register_withValidInput_returnsAccepted() throws Exception {
		RegisterRequest registerRequest = new RegisterRequest("alice@example.com", "Password123!");
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "Password123!"
				}
				""";

		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isAccepted())
			.andExpect(content().string(""));

		verify(this.userService).register(registerRequest);
	}
	
	@Test 
	void register_withDuplicatedGmail_returnConflict() throws Exception {
		RegisterRequest registerRequest = new RegisterRequest("alice@example.com", "Password123!");
		String body = """
				{
				  "email": "alice@example.com",
				  "password": "Password123!"
				}
				""";
		doThrow(new ResponseStatusException(HttpStatus.CONFLICT))
			.when(this.userService).register(registerRequest);
		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isConflict())
			.andExpect(content().string(""));
		verify(userService).register(registerRequest);
	}

	@Test
	void getProfile_withCorrectAuthentication_returnProfile() throws Exception {
		UUID userId = UUID.randomUUID();
		UserProfileResponse userResponse = new UserProfileResponse(                                                                                                       
				userId,                                                                                                                                                       
				"alice@example.com",                                                                                                                                          
				"Alice Smith",                                                                                                                                                
				"0123456789",                                                                                                                                                 
				"123 Main Street",                                                                                                                                            
				LocalDate.of(2000, 1, 15),                                                                                                                                    
				"https://example.com/avatar.png"                                                                                                                              
				);                                
		when(userService.getProfile(userId)).thenReturn(userResponse);

		this.mockMvc.perform(get(GET_PROFILE_URL)
				.with(jwt().jwt(token -> token.subject(userId.toString()))))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.userId").value(userId.toString()))
			.andExpect(jsonPath("$.email").value(userResponse.email()))
			.andExpect(jsonPath("$.fullName").value(userResponse.fullName()))
			.andExpect(jsonPath("$.phoneNumber").value(userResponse.phoneNumber()))
			.andExpect(jsonPath("$.address").value(userResponse.address()))
			.andExpect(jsonPath("$.dateOfBirth").value(userResponse.dateOfBirth().toString()))
			.andExpect(jsonPath("$.avatarUrl").value(userResponse.avatarUrl()));

		verify(this.userService).getProfile(userId);
	}
	@Test
	void getProfile_withUnauthenticated_returnUnauthorized() throws Exception {
		this.mockMvc.perform(get(GET_PROFILE_URL))
				.andExpect(status().isUnauthorized());
		verifyNoInteractions(userService);
	}
}
