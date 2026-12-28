package org.IAM.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.util.List;
import java.util.UUID;

import org.IAM.dto.LoginRequest;
import org.IAM.repositories.CustomUserDetails;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {
	@Mock AuthenticationManager manager;
	@InjectMocks AuthService service;
	private final LoginRequest request = new LoginRequest("alex@example.com", "password");
	private final UsernamePasswordAuthenticationToken credentials =
		UsernamePasswordAuthenticationToken.unauthenticated(request.email(), request.password());

	// POST /api/v1/auth/login
	@Test
	void login_authenticatesSubmittedCredentialsAndReturnsPrincipalId() {
		var principal = mock(CustomUserDetails.class);
		UUID id = UUID.randomUUID();
		when(principal.getUserId()).thenReturn(id);
		when(manager.authenticate(credentials))
			.thenReturn(UsernamePasswordAuthenticationToken.authenticated(principal, null, List.of()));

		assertEquals(id, service.login(request));
	}

	@Test
	void login_propagatesBadCredentials() {
		when(manager.authenticate(credentials)).thenThrow(new BadCredentialsException("Invalid credentials"));
		assertThrows(BadCredentialsException.class, () -> service.login(request));
	}

	@Test
	void login_propagatesDisabledAccount() {
		when(manager.authenticate(credentials)).thenThrow(new DisabledException("Disabled"));
		assertThrows(DisabledException.class, () -> service.login(request));
	}
}
