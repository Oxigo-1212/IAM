package org.IAM.service;

import java.util.UUID;

import org.IAM.dto.LoginRequest;
import org.IAM.repositories.CustomUserDetails;
import org.springframework.stereotype.Service;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

@Service
public class AuthService {
	private final AuthenticationManager authenticationManager;

	public AuthService(AuthenticationManager authenticationManager){
		this.authenticationManager = authenticationManager;
	}

	public UUID login(LoginRequest loginRequest){
		Authentication unauthenticated = UsernamePasswordAuthenticationToken.unauthenticated(loginRequest.email(), loginRequest.password());
		Authentication authenticated = authenticationManager.authenticate(unauthenticated);
		CustomUserDetails userDetails = (CustomUserDetails) authenticated.getPrincipal();
		return userDetails.getUserId();
	}
}
