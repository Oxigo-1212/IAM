package org.IAM.service;

import java.util.Locale;

import org.IAM.dto.RegisterRequest;
import org.IAM.user.User;
import org.IAM.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service 
public class UserService {
	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;

	public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder){
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
	}
	@Transactional
	public User register(RegisterRequest registerRequest){
		String email = registerRequest.email().trim().toLowerCase(Locale.ENGLISH);

		if(userRepository.existsByEmail(email)){
			throw new ResponseStatusException(HttpStatus.CONFLICT, "Email is already existed");
		}

		String hashedPassword = passwordEncoder.encode(registerRequest.password());

		return userRepository.save(new User(email, hashedPassword));
	}
}
