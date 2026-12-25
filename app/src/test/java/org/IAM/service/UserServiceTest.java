package org.IAM.service;

import java.time.LocalDate;
import java.util.Optional;
import java.util.UUID;

import org.IAM.dto.UpdateProfileRequest;
import org.IAM.repositories.User;
import org.IAM.repositories.UserProfile;
import org.IAM.repositories.UserProfileRepository;
import org.IAM.repositories.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UserServiceTest {
	@Test
	void updateProfile_preservesNullInputsAndClearsBlankText() {
		var profiles = mock(UserProfileRepository.class);
		var service = new UserService(mock(UserRepository.class), profiles, mock(PasswordEncoder.class),
			mock(RedisService.class), mock(EmailService.class));
		UUID userId = UUID.randomUUID();
		LocalDate birthday = LocalDate.of(1995, 3, 15);
		var profile = new UserProfile(mock(User.class), "Alice", "123", "Jakarta", birthday, "avatar.png");
		when(profiles.findById(userId)).thenReturn(Optional.of(profile));

		service.updateProfile(userId, new UpdateProfileRequest("Alice Smith", null, "  ", null, ""));

		assertEquals("Alice Smith", profile.getFullName());
		assertEquals("123", profile.getPhoneNumber());
		assertNull(profile.getAddress());
		assertEquals(birthday, profile.getDateOfBirth());
		assertNull(profile.getAvatarUrl());
	}
}
