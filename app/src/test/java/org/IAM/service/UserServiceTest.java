package org.IAM.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.time.Duration;
import java.time.LocalDate;
import java.util.Optional;
import java.util.UUID;

import org.IAM.config.PasswordResetProperties;
import org.IAM.dto.RegisterRequest;
import org.IAM.dto.UpdateProfileRequest;
import org.IAM.dto.UserProfileResponse;
import org.IAM.exceptions.TooManyPasswordAttemptsException;
import org.IAM.repositories.User;
import org.IAM.repositories.UserProfile;
import org.IAM.repositories.UserProfileRepository;
import org.IAM.repositories.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.server.ResponseStatusException;

@ExtendWith(MockitoExtension.class)
public class UserServiceTest {

	private static final String EMAIL = "alex@example.com";
	private static final String INPUT_EMAIL = " Alex@EXAMPLE.com ";
	private final UUID userId = UUID.randomUUID();
	private final User user = new User(EMAIL, "old-hash");

	@Mock
	private UserRepository userRepository;

	@Mock
	private UserProfileRepository userProfileRepository;

	@Mock
	private PasswordEncoder passwordEncoder;

	@Mock
	private RedisService redisService;

	@Mock
	private EmailService emailService;

	@Mock
	private PasswordResetProperties reset;

	@InjectMocks
	private UserService userService;

	// POST /api/v1/auth/forgot-password
	@Test
	void forgotPassword_emailsSameSixDigitCodeAsStored() {
		when(reset.codeTtl()).thenReturn(Duration.ofMinutes(7));
		givenRegisteredUser();

		userService.forgotPassword(INPUT_EMAIL);

		var code = ArgumentCaptor.forClass(String.class);
		verify(redisService).saveResetCode(eq(userId), code.capture());
		assertTrue(code.getValue().matches("[0-9]{6}"));
		verify(emailService).send(eq(EMAIL), anyString(), eq("Your code is " + code.getValue() + ". It expires in 7 minutes."));
	}

	@Test
	void forgotPassword_unknownEmailCountsTowardLimitWithoutSendingMail() {
		userService.forgotPassword(EMAIL);
		verify(redisService).checkPasswordResetRequestLimit(EMAIL);
		verifyNoInteractions(emailService);
	}

	@Test
	void forgotPassword_duringCooldownDoesNotReplaceCode() {
		doThrow(new TooManyPasswordAttemptsException()).when(redisService).checkPasswordResetRequestLimit(EMAIL);
		assertThrows(TooManyPasswordAttemptsException.class, () -> userService.forgotPassword(INPUT_EMAIL));
		verifyNoInteractions(userRepository);
		verify(redisService, never()).saveResetCode(any(), any());
		verifyNoInteractions(emailService);
	}

	// POST /api/v1/auth/reset-password
	@Test
	void resetPassword_validCodeChangesPasswordAndRevokesAllSessions() {
		givenRegisteredUser();
		when(redisService.verifyAndConsumeResetCode(userId, "012345")).thenReturn(true);
		when(passwordEncoder.encode("new-password")).thenReturn("new-hash");

		userService.resetPassword(INPUT_EMAIL, "012345", "new-password");

		assertEquals("new-hash", user.getPassword());
		verify(userRepository).save(user);
		verify(redisService).revokeAll(userId);
	}

	@Test
	void resetPassword_invalidCodePreservesPasswordAndSessions() {
		givenRegisteredUser();
		when(redisService.verifyAndConsumeResetCode(userId, "123456")).thenReturn(false);

		assertThrows(BadCredentialsException.class,
			() -> userService.resetPassword(EMAIL, "123456", "new-password"));
		assertEquals("old-hash", user.getPassword());
		verify(userRepository, never()).save(any());
		verify(redisService, never()).revokeAll(any());
		verifyNoInteractions(passwordEncoder);
	}

	@Test
	void resetPassword_unknownEmailRejectsBeforeCodeLookup() {
		assertThrows(BadCredentialsException.class,
			() -> userService.resetPassword(EMAIL, "123456", "new-password"));
		verifyNoInteractions(redisService, passwordEncoder);
		verify(userRepository, never()).save(any());
	}

	// POST /api/v1/users/register
	@Test
	public void register_whenValidInput_savesUserAndProfile() {
		// Arrange
		RegisterRequest request = new RegisterRequest(INPUT_EMAIL, "Password123!");
		User savedUser = new User(EMAIL, "encoded-password");
		when(userRepository.existsByEmail(EMAIL)).thenReturn(false);
		when(passwordEncoder.encode(request.password())).thenReturn("encoded-password");
		when(userRepository.save(any(User.class))).thenReturn(savedUser);

		// Act
		userService.register(request);

		// Assert
		ArgumentCaptor<User> account = ArgumentCaptor.forClass(User.class);
		verify(userRepository).save(account.capture());
		assertEquals(EMAIL, account.getValue().getEmail());
		assertEquals("encoded-password", account.getValue().getPassword());

		ArgumentCaptor<UserProfile> profile = ArgumentCaptor.forClass(UserProfile.class);
		verify(userProfileRepository).save(profile.capture());
		assertSame(savedUser, profile.getValue().getUser());
	}

	@Test
	void register_whenEmailAlreadyExists_rejectsBeforeSaving() {
		RegisterRequest request = new RegisterRequest(INPUT_EMAIL, "Password123!");
		when(userRepository.existsByEmail(EMAIL)).thenReturn(true);

		var error = assertThrows(ResponseStatusException.class, () -> userService.register(request));

		assertEquals(HttpStatus.CONFLICT, error.getStatusCode());
		verify(userRepository, never()).save(any());
		verifyNoInteractions(userProfileRepository, passwordEncoder);
	}

	// POST /api/v1/users/changePassword
	@Test
	void changePassword_correctOldPasswordSavesEncodedReplacement() {
		when(userRepository.findById(userId)).thenReturn(Optional.of(user));
		when(passwordEncoder.matches("old-password", "old-hash")).thenReturn(true);
		when(passwordEncoder.encode("new-password")).thenReturn("new-hash");

		userService.changePassword(userId, "new-password", "old-password");

		assertEquals("new-hash", user.getPassword());
		verify(userRepository).save(user);
	}

	@Test
	void changePassword_wrongOldPasswordLeavesUserUnchanged() {
		when(userRepository.findById(userId)).thenReturn(Optional.of(user));
		when(passwordEncoder.matches("wrong", "old-hash")).thenReturn(false);

		assertThrows(BadCredentialsException.class,
			() -> userService.changePassword(userId, "new-password", "wrong"));
		assertEquals("old-hash", user.getPassword());
		verify(passwordEncoder, never()).encode(any());
		verify(userRepository, never()).save(any());
	}

	@Test
	void changePassword_unknownUserFailsBeforeEncoding() {
		assertThrows(UsernameNotFoundException.class,
			() -> userService.changePassword(userId, "new-password", "old-password"));
		verifyNoInteractions(passwordEncoder);
		verify(userRepository, never()).save(any());
	}

	// PATCH /api/v1/users/me
	@Test
	void updateProfile_preservesOmittedFieldsAndClearsBlankFields() {
		LocalDate birth = LocalDate.of(1990, 5, 1);
		var profile = new UserProfile(user, "Alex", "123", "Home", birth, "avatar");
		when(userProfileRepository.findById(userId)).thenReturn(Optional.of(profile));

		userService.updateProfile(userId, new UpdateProfileRequest("Sam", null, "  ", null, null));

		assertEquals("Sam", profile.getFullName());
		assertEquals("123", profile.getPhoneNumber());
		assertNull(profile.getAddress());
		assertEquals(birth, profile.getDateOfBirth());
		assertEquals("avatar", profile.getAvatarUrl());
	}

	@Test
	void updateProfile_updatesAllFields() {
		var profile = new UserProfile(user, null, null, null, null, null);
		when(userProfileRepository.findById(userId)).thenReturn(Optional.of(profile));
		LocalDate birth = LocalDate.of(1990, 5, 1);

		userService.updateProfile(userId, new UpdateProfileRequest("Sam", "123", "Home", birth, "avatar"));

		assertEquals("Sam", profile.getFullName());
		assertEquals("123", profile.getPhoneNumber());
		assertEquals("Home", profile.getAddress());
		assertEquals(birth, profile.getDateOfBirth());
		assertEquals("avatar", profile.getAvatarUrl());
	}

	@Test
	void updateProfile_missingProfileReturnsNotFound() {
		var request = new UpdateProfileRequest("Sam", null, null, null, null);
		when(userProfileRepository.findById(userId)).thenReturn(Optional.empty());

		var error = assertThrows(ResponseStatusException.class, () -> userService.updateProfile(userId, request));

		verify(userProfileRepository).findById(userId);
		assertEquals(HttpStatus.NOT_FOUND, error.getStatusCode());
		assertEquals("User profile not found", error.getReason());
	}

	// GET /api/v1/users/me
	@Test
	void getProfile_returnsCallerDetails() {
		LocalDate birth = LocalDate.of(1990, 5, 1);
		var profile = new UserProfile(user, "Alex", "123", "Home", birth, "avatar");
		ReflectionTestUtils.setField(profile, "userID", userId);
		when(userProfileRepository.findById(userId)).thenReturn(Optional.of(profile));

		assertEquals(new UserProfileResponse(userId, EMAIL, "Alex", "123", "Home", birth, "avatar"),
			userService.getProfile(userId));
	}

	@Test
	void getProfile_missingProfileReturnsNotFound() {
		when(userProfileRepository.findById(userId)).thenReturn(Optional.empty());

		var error = assertThrows(ResponseStatusException.class, () -> userService.getProfile(userId));

		verify(userProfileRepository).findById(userId);
		assertEquals(HttpStatus.NOT_FOUND, error.getStatusCode());
		assertEquals("User profile not found", error.getReason());
	}

	private void givenRegisteredUser() {
		ReflectionTestUtils.setField(user, "userID", userId);
		when(userRepository.findByEmail(EMAIL)).thenReturn(Optional.of(user));
	}
}
