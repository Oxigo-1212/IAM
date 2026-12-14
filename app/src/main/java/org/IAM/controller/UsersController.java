package org.IAM.controller;

import org.IAM.dto.RegisterRequest;
import org.IAM.dto.RegisterResponse;
import org.IAM.service.UserService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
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
}
