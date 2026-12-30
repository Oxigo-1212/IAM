package org.IAM.controller;

import java.util.UUID;

import org.IAM.dto.ForgotPasswordRequest;
import org.IAM.dto.LoginRequest;
import org.IAM.dto.LoginResponse;
import org.IAM.dto.RefreshRequest;
import org.IAM.dto.RefreshResponse;
import org.IAM.dto.ResetPasswordRequest;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.IAM.exceptions.TooManyPasswordAttemptsException;
import org.IAM.service.AuthService;
import org.IAM.service.JwtService;
import org.IAM.service.RedisService;
import org.IAM.service.RefreshTokenService;
import org.IAM.service.UserService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
	private final AuthService authService;
	private final JwtService jwtService;
	private final RefreshTokenService refreshTokenService;
	private final RedisService redisService;
	private final UserService userService;

	public AuthController(AuthService authService, JwtService jwtService, RefreshTokenService refreshTokenService,
			RedisService redisService, UserService userService) {
		this.authService = authService;
		this.jwtService = jwtService;
		this.refreshTokenService = refreshTokenService;
		this.redisService = redisService;
		this.userService = userService;
	}

	@ExceptionHandler(TooManyPasswordAttemptsException.class)
	public ResponseEntity<Void> tooManyPasswordAttempts() {
		return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build();
	}

	@PostMapping("/forgot-password")
	public ResponseEntity<Void> forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
		userService.forgotPassword(request.email());
		return ResponseEntity.accepted().build();
	}

	@PostMapping("/reset-password")
	public ResponseEntity<Void> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
		try {
			userService.resetPassword(request.email(), request.code(), request.newPassword());
			return ResponseEntity.noContent().build();
		} catch (BadCredentialsException ex) {
			return ResponseEntity.badRequest().build();
		}
	}

	@PostMapping("/refresh")
	public ResponseEntity<RefreshResponse> refresh(@RequestBody @Valid RefreshRequest refreshRequest) {
		try {
			String oldToken = refreshRequest.refreshToken();
			UUID userId = redisService.verifyUser(oldToken);
			String sessionId = refreshTokenService.extractSessionId(oldToken);
			String newRefreshToken = refreshTokenService.generateRefreshToken(sessionId);
			String accessToken = jwtService.issueAccessToken(userId, sessionId);
			redisService.revoke(oldToken);
			redisService.set(userId.toString(), newRefreshToken);
			return ResponseEntity.ok(new RefreshResponse(accessToken, newRefreshToken));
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
		String sessionId = UUID.randomUUID().toString();
		String accessToken = jwtService.issueAccessToken(userID, sessionId);
		String refreshToken = refreshTokenService.generateRefreshToken(sessionId);
		this.redisService.set(userID.toString(), refreshToken);

		return ResponseEntity.ok(new LoginResponse(accessToken, refreshToken, "Bearer"));
	}

	@PostMapping("/logout")
	public ResponseEntity<Void> logout(@AuthenticationPrincipal Jwt jwt) {
		redisService.revokeAll(UUID.fromString(jwt.getSubject()));
		return ResponseEntity.noContent().build();
	}
}
