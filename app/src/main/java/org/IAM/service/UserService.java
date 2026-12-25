package org.IAM.service;

import java.util.Locale;
import java.util.UUID;

import org.IAM.dto.RegisterRequest;
import org.IAM.dto.UpdateProfileRequest;
import org.IAM.dto.UserProfileResponse;
import org.IAM.repositories.User;
import org.IAM.repositories.UserProfile;
import org.IAM.repositories.UserProfileRepository;
import org.IAM.repositories.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class UserService {
	private final UserRepository userRepository;
	private final UserProfileRepository userProfileRepository;
	private final PasswordEncoder passwordEncoder;

	public UserService(UserRepository userRepository,UserProfileRepository userProfileRepository, PasswordEncoder passwordEncoder) {
		this.userRepository = userRepository;
		this.userProfileRepository = userProfileRepository;
		this.passwordEncoder = passwordEncoder;
	}
	
	@Transactional
	public void register(RegisterRequest registerRequest){
		String email = registerRequest.email().trim().toLowerCase(Locale.ENGLISH);

		if(userRepository.existsByEmail(email)){
			throw new ResponseStatusException(HttpStatus.CONFLICT, "Email is already existed");
		}

		String hashedPassword = passwordEncoder.encode(registerRequest.password());
		User savedUser = userRepository.save(new User(email, hashedPassword));
		UserProfile userProfile = new UserProfile(savedUser, null, null, null, null, null);
		userProfileRepository.save(userProfile);
	}

	@Transactional 
	public void changePassword(UUID userId, String newPassword, String oldPassword) {
		User user = this.userRepository.findById(userId).orElseThrow(() ->  new UsernameNotFoundException("User is not found"));
		if(!passwordEncoder.matches(oldPassword, user.getPassword())) {
			throw new BadCredentialsException("Invalid credential");
		}
		user.setPassword(this.passwordEncoder.encode(newPassword));
		this.userRepository.save(user);
	}

	private UserProfile findProfile(UUID userId) {
		return userProfileRepository.findById(userId)
			.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User profile not found"));
	}

	@Transactional
	public void updateProfile(UUID userId, UpdateProfileRequest request) {
		UserProfile profile = findProfile(userId);
		if (request.fullName() != null) {
			profile.setFullName(blankToNull(request.fullName()));
		}
		if (request.phoneNumber() != null) {
			profile.setPhoneNumber(blankToNull(request.phoneNumber()));
		}
		if (request.address() != null) {
			profile.setAddress(blankToNull(request.address()));
		}
		if (request.dateOfBirth() != null) {
			profile.setDateOfBirth(request.dateOfBirth());
		}
		if (request.avatarUrl() != null) {
			profile.setAvatarUrl(blankToNull(request.avatarUrl()));
		}
	}

	private static String blankToNull(String value) {
		if (value.isBlank()) {
			return null;
		}
		return value;
	}

	@Transactional(readOnly = true)
	public UserProfileResponse getProfile(UUID userId) {
		UserProfile profile = findProfile(userId);

		return new UserProfileResponse(
				profile.getUserID(),
				profile.getUser().getEmail(),
				profile.getFullName(),
				profile.getPhoneNumber(),
				profile.getAddress(),
				profile.getDateOfBirth(),
				profile.getAvatarUrl());
	}
}
