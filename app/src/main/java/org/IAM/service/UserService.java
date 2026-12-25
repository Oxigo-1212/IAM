package org.IAM.service;

import java.util.Locale;
import java.util.UUID;

import org.IAM.dto.RegisterRequest;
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

	@Transactional(readOnly = true)
	public UserProfileResponse getProfile(UUID userID) {
		UserProfile profile = userProfileRepository.findById(userID)
			.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User profile not found"));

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
