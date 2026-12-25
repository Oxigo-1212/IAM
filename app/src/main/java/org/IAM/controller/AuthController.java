package org.IAM.controller;

import java.util.UUID;

import org.IAM.dto.LoginRequest;
import org.IAM.dto.LoginResponse;
import org.IAM.dto.RefreshRequest;
import org.IAM.dto.RefreshResponse;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.IAM.service.AuthService;
import org.IAM.service.JwtService;
import org.IAM.service.RedisService;
import org.IAM.service.RefreshTokenService;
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
	private final RefreshTokenService refreshTokenService;
	private final RedisService redisService;

	public AuthController(AuthService authService, JwtService jwtService, RefreshTokenService refreshTokenService, RedisService redisService){
		this.authService = authService;
		this.jwtService = jwtService;
		this.refreshTokenService = refreshTokenService;
		this.redisService = redisService;
	}

	@PostMapping("/refresh")
	public ResponseEntity<RefreshResponse> refresh(@RequestBody @Valid RefreshRequest refreshRequest) {
		try{
			UUID userId = redisService.verify(refreshRequest.refreshToken());
			return ResponseEntity.ok(new RefreshResponse(jwtService.issueAccessToken(userId),
						refreshTokenService.generateRefreshToken(refreshTokenService.extractSessionId(refreshRequest.refreshToken()))));
		} catch (InvalidRefreshTokenException e) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
		}
	}

	@PostMapping("/login")
	public ResponseEntity<LoginResponse> login(@RequestBody @Valid LoginRequest loginRequest){
		UUID userID;
		try {
			userID = authService.login(loginRequest);
		} catch (BadCredentialsException | AccountStatusException ex) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
		}
		String accessToken = jwtService.issueAccessToken(userID);
		String refreshToken = refreshTokenService.generateRefreshToken();
		this.redisService.set(userID.toString(), refreshToken);

		return ResponseEntity.ok(new LoginResponse(accessToken, refreshToken, "Bearer"));
	}
}
