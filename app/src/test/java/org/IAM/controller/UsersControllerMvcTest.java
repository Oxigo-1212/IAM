package org.IAM.controller;

import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt; 

import java.time.LocalDate;
import java.util.UUID;

import static org.mockito.Mockito.when;

import org.IAM.config.JwtConfig;
import org.IAM.config.SecurityConfig;
import org.IAM.dto.RegisterRequest;
import org.IAM.dto.UserProfileResponse;
import org.IAM.service.UserService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.filter.annotation.TypeExcludeFilters;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;

import jakarta.mail.internet.ContentType;

@WebMvcTest(UsersController.class)
@Import({SecurityConfig.class, JwtConfig.class})
class UsersControllerMvcTest {

	private static final String REGISTER_URL = "/api/v1/users/register";
	private static final String GET_PROFILE_URL = "/api/v1/users/me";

	@Autowired
	private MockMvc mockMvc;

	@MockitoBean
	private UserService userService;

	@MockitoBean                                                                                                                                                      
	private UserDetailsService userDetailsService;                                                                                                                    

	@Test
	void register_withValidInput_returnsCreated() throws Exception {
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
			.andExpect(status().isCreated())
			.andExpect(jsonPath("$.status").value(true));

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
		when(this.userService.register(registerRequest)).thenThrow(new ResponseStatusException(HttpStatus.CONFLICT));
		this.mockMvc.perform(post(REGISTER_URL)
				.contentType(MediaType.APPLICATION_JSON)
				.content(body))
			.andExpect(status().isConflict())
			.andExpect(jsonPath("$.status").value(false));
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
}
