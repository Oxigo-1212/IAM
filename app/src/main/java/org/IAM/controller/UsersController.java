package org.IAM.controller;

import java.util.UUID;

import org.IAM.dto.ChangePasswordRequest;
import org.IAM.dto.RegisterRequest;
import org.IAM.dto.RegisterResponse;
import org.IAM.dto.UserProfileResponse;
import org.IAM.service.UserService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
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

	public UsersController(UserService userService) {
		this.userService = userService;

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

	@PostMapping("/changePassword")
	public ResponseEntity<ChangePasswordRequest> changePassword(@AuthenticationPrincipal Jwt jwt, @RequestBody @Valid ChangePasswordRequest changePasswordRequest){
		try {
			this.userService.changePassword(UUID.fromString(jwt.getSubject()),
					changePasswordRequest.newPassword(), changePasswordRequest.oldPassword());
			return ResponseEntity.ok().build();
		} catch (UsernameNotFoundException  | BadCredentialsException ex) {
			return ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
		}
	}
}
