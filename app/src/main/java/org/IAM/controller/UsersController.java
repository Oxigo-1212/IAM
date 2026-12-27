package org.IAM.controller;

import java.util.UUID;

import org.IAM.dto.ChangePasswordRequest;
import org.IAM.dto.ChangePasswordResponse;
import org.IAM.dto.RegisterRequest;
import org.IAM.dto.RegisterResponse;
import org.IAM.dto.UpdateProfileRequest;
import org.IAM.dto.UserProfileResponse;
import org.IAM.service.JwtService;
import org.IAM.service.RedisService;
import org.IAM.service.RefreshTokenService;
import org.IAM.service.UserService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import jakarta.validation.Valid;

@RestController 
@RequestMapping("/api/v1/users")
public class UsersController {
	private final UserService userService;
	private final RedisService redisService;
	private final RefreshTokenService refreshTokenService;
	private final JwtService jwtService;

	public UsersController(UserService userService,
			RedisService redisService, RefreshTokenService refreshTokenService,
			JwtService jwtService) {
		this.userService = userService;
		this.redisService = redisService;
		this.refreshTokenService = refreshTokenService;
		this.jwtService = jwtService;
	}

	@PostMapping("/register") 
	public ResponseEntity<RegisterResponse> register(@Valid @RequestBody RegisterRequest request) {
		try { 
      userService.register(request);
			return ResponseEntity.status(HttpStatus.CREATED).body(new RegisterResponse(true));
		} catch (ResponseStatusException e) {
			return ResponseEntity.status(HttpStatus.CONFLICT).body(new RegisterResponse(false));
		}
	}

	@GetMapping("/me")
	public ResponseEntity<UserProfileResponse> getMe(@AuthenticationPrincipal Jwt jwt) {
		UUID userId = UUID.fromString(jwt.getSubject());
		return ResponseEntity.ok(userService.getProfile(userId));
	}

	@PatchMapping("/me")
	public ResponseEntity<Void> updateProfile(@AuthenticationPrincipal Jwt jwt,
			@Valid @RequestBody UpdateProfileRequest request) {
		userService.updateProfile(UUID.fromString(jwt.getSubject()), request);
		return ResponseEntity.noContent().build();
	}

	@PostMapping("/changePassword")
	public ResponseEntity<ChangePasswordResponse> changePassword(@AuthenticationPrincipal Jwt jwt, @RequestBody @Valid ChangePasswordRequest changePasswordRequest){
		try {
			UUID userId = UUID.fromString(jwt.getSubject());
			this.userService.changePassword(userId,
					changePasswordRequest.newPassword(), changePasswordRequest.oldPassword());
			redisService.revokeAll(userId);
			String sessionId = UUID.randomUUID().toString();
			String refreshToken = this.refreshTokenService.generateRefreshToken(sessionId);
			String accessToken = jwtService.issueAccessToken(userId, sessionId);
			redisService.set(userId.toString(), refreshToken);
			return ResponseEntity.accepted().body(new ChangePasswordResponse(accessToken, refreshToken));
		} catch (UsernameNotFoundException  | BadCredentialsException ex) {
			return ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
		}
	}
}
