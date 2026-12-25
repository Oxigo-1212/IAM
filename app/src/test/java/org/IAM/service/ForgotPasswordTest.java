package org.IAM.service;

import java.time.Duration;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import org.IAM.config.RefreshTokenProperties;
import org.IAM.repositories.User;
import org.IAM.repositories.UserProfileRepository;
import org.IAM.repositories.UserRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class ForgotPasswordTest {
	private final UserRepository users = mock(UserRepository.class);
	private final JavaMailSender mail = mock(JavaMailSender.class);
	private final StringRedisTemplate redis = mock(StringRedisTemplate.class, RETURNS_DEEP_STUBS);
	private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
	private final RefreshTokenProperties properties = new RefreshTokenProperties(Duration.ofDays(7));
	private final UserService service = new UserService(users, mock(UserProfileRepository.class), encoder,
		new RedisService(redis, properties, new RefreshTokenService(properties)),
		new EmailService(mail, "sender@example.com"));

	@Test
	void emailsOneCodeAndStoresOnlyItsHashDuringCooldown() {
		UUID id = UUID.randomUUID();
		User user = mock(User.class);
		when(user.getUserID()).thenReturn(id);
		when(user.getEmail()).thenReturn("alice@example.com");
		when(user.getIsActive()).thenReturn(true);
		when(users.findByEmail("alice@example.com")).thenReturn(Optional.of(user));
		var values = redis.opsForValue();
		when(values.setIfAbsent("reset:cooldown:" + id, "1", Duration.ofMinutes(1))).thenReturn(true, false);

		service.forgotPassword("Alice@example.com");
		service.forgotPassword("alice@example.com");

		var message = ArgumentCaptor.forClass(SimpleMailMessage.class);
		verify(mail).send(message.capture());
		assertArrayEquals(new String[]{"alice@example.com"}, message.getValue().getTo());
		var code = Pattern.compile("[0-9]{6}").matcher(message.getValue().getText());
		assertTrue(code.find());
		var hash = ArgumentCaptor.forClass(String.class);
		verify(values).set(eq("reset:code:" + id), hash.capture(), eq(Duration.ofMinutes(10)));
		assertTrue(encoder.matches(code.group(), hash.getValue()));
	}

	@Test
	void skipsUnknownAndInactiveAccounts() {
		when(users.findByEmail("inactive@example.com")).thenReturn(Optional.of(mock(User.class)));
		service.forgotPassword("unknown@example.com");
		service.forgotPassword("inactive@example.com");
		verifyNoInteractions(mail, redis);
	}
}
