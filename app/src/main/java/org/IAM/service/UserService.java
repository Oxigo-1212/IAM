package org.IAM.service;

import java.security.SecureRandom;
import java.util.Locale;
import java.util.UUID;

import org.IAM.config.PasswordResetProperties;
import org.IAM.dto.RegisterRequest;
import org.IAM.dto.UpdateProfileRequest;
import org.IAM.dto.UserProfileResponse;
import org.IAM.repositories.User;
import org.IAM.repositories.UserProfile;
import org.IAM.repositories.UserProfileRepository;
import org.IAM.repositories.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.scheduling.annotation.Async;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class UserService {
	private final SecureRandom random = new SecureRandom();
	private final RedisService redisService;
	private final EmailService emailService;
	private final PasswordResetProperties reset;
	private final UserRepository userRepository;
	private final UserProfileRepository userProfileRepository;
	private final PasswordEncoder passwordEncoder;

	public UserService(UserRepository userRepository, UserProfileRepository userProfileRepository,
			PasswordEncoder passwordEncoder, RedisService redisService, EmailService emailService,
			PasswordResetProperties reset) {
		this.reset = reset;
		this.userRepository = userRepository;
		this.userProfileRepository = userProfileRepository;
		this.passwordEncoder = passwordEncoder;
		this.redisService = redisService;
		this.emailService = emailService;
	}

	public void forgotPassword(String email) {
		String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
		redisService.checkPasswordResetRequestLimit(normalizedEmail);
		User user = userRepository.findByEmail(normalizedEmail).orElse(null);
		if (user == null) {
			return;
		}

		String code = String.format(Locale.ROOT, "%06d", random.nextInt(1_000_000));
		redisService.saveResetCode(user.getUserID(), code);
		long seconds = reset.codeTtl().toSeconds();
		String lifetime = seconds % 60 == 0 ? seconds / 60 + " minutes" : seconds + " seconds";
		emailService.send(user.getEmail(), "Your password reset code",
			"Your code is " + code + ". It expires in " + lifetime + ".");
	}

	public void resetPassword(String email, String code, String newPassword) {
		User user = userRepository.findByEmail(email.trim().toLowerCase(Locale.ROOT))
			.orElseThrow(() -> new BadCredentialsException("Invalid or expired code"));
		if (!redisService.verifyAndConsumeResetCode(user.getUserID(), code)) {
			throw new BadCredentialsException("Invalid or expired code");
		}

		updatePassword(user, newPassword);
		redisService.revokeAll(user.getUserID());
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
		updatePassword(user, newPassword);
	}

	private void updatePassword(User user, String newPassword) {
		user.setPassword(passwordEncoder.encode(newPassword));
		this.userRepository.save(user);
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

	private UserProfile findProfile(UUID userId) {
		return userProfileRepository.findById(userId)
			.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User profile not found"));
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
