package org.IAM.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.util.Optional;
import java.util.UUID;

import org.IAM.repositories.CustomUserDetails;
import org.IAM.repositories.User;
import org.IAM.repositories.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

class CustomUserDetailsServiceTest {
	private final UserRepository users = mock(UserRepository.class);
	private final CustomUserDetailsService service = new CustomUserDetailsService(users);

	// POST /api/v1/auth/login
	@ParameterizedTest
	@ValueSource(booleans = {true, false})
	void loadUserByUsername_normalizesEmailAndPreservesAccountStatus(boolean active) {
		UUID id = UUID.randomUUID();
		User user = mock(User.class);
		when(user.getUserID()).thenReturn(id);
		when(user.getEmail()).thenReturn("alex@example.com");
		when(user.getPassword()).thenReturn("hash");
		when(user.getIsActive()).thenReturn(active);
		when(users.findByEmail("alex@example.com")).thenReturn(Optional.of(user));

		var details = assertInstanceOf(CustomUserDetails.class,
			service.loadUserByUsername(" Alex@Example.com "));

		assertEquals(id, details.getUserId());
		assertEquals("alex@example.com", details.getUsername());
		assertEquals("hash", details.getPassword());
		assertEquals(active, details.isEnabled());
	}

	@Test
	void loadUserByUsername_rejectsUnknownEmail() {
		assertThrows(UsernameNotFoundException.class, () -> service.loadUserByUsername("missing@example.com"));
	}
}
