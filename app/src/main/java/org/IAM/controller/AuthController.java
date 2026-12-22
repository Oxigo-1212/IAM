package org.IAM.controller;

import java.util.UUID;

import org.IAM.dto.LoginRequest;
import org.IAM.dto.LoginResponse;
import org.IAM.service.AuthService;
import org.IAM.service.JwtService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
	private final AuthService authService;
	private final JwtService jwtService;

	public AuthController(AuthService authService, JwtService jwtService){
		this.authService = authService;
		this.jwtService = jwtService;
	}

	@PostMapping("/login")
	public ResponseEntity<LoginResponse> login(@RequestBody @Valid LoginRequest loginRequest){
		UUID userID;
		try {
			userID = authService.login(loginRequest);
		} catch (BadCredentialsException | AccountStatusException ex) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
		}
		String token = jwtService.issueAccessToken(userID);
		return ResponseEntity.ok(new LoginResponse(token, "Bearer"));
	}
}
