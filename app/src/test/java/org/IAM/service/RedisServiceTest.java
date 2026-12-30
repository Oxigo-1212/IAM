package org.IAM.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import org.IAM.config.PasswordResetProperties;
import org.IAM.config.RefreshTokenProperties;
import org.IAM.exceptions.InvalidRefreshTokenException;
import org.IAM.exceptions.TooManyPasswordAttemptsException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.BeforeEach;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.SetOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class RedisServiceTest {
	private final UUID id = UUID.randomUUID();
	private final String owner = id.toString();
	private final String codeKey = "reset:code:" + id;
	private final String attemptsKey = "reset:attempts:" + id;

	@Mock StringRedisTemplate redis;
	@Mock ValueOperations<String, String> values;
	@Mock SetOperations<String, String> sets;
	@Mock RefreshTokenProperties properties;
	@Mock RefreshTokenService tokens;
	@Mock PasswordEncoder encoder;
	private final PasswordResetProperties reset = new PasswordResetProperties(
		5, Duration.ofMinutes(1), 5, Duration.ofMinutes(2), Duration.ofMinutes(10));
	private RedisService service;

	@BeforeEach
	void setUp() {
		service = new RedisService(redis, properties, tokens, encoder, reset);
	}

	// POST /api/v1/auth/refresh
	@Test
	void verifyUser_returnsOwnerForLiveDigest() {
		when(redis.opsForValue()).thenReturn(values);
		when(tokens.hashRefreshToken("token")).thenReturn("digest");
		when(values.get("digest")).thenReturn(owner);
		assertEquals(id, service.verifyUser("token"));
	}

	@Test
	void verifyUser_missingUnindexedDigestDoesNotRevokeSession() {
		when(redis.opsForValue()).thenReturn(values);
		when(redis.opsForSet()).thenReturn(sets);
		when(tokens.hashRefreshToken("token")).thenReturn("missing");
		when(tokens.extractSessionId("token")).thenReturn("session");
		assertThrows(InvalidRefreshTokenException.class, () -> service.verifyUser("token"));
		verify(sets).isMember("session", "missing");
		verify(redis, never()).delete("session");
	}

	@Test
	void verifyUser_replayRevokesReplacementInSameSession() {
		when(redis.opsForValue()).thenReturn(values);
		when(redis.opsForSet()).thenReturn(sets);
		when(tokens.hashRefreshToken("token")).thenReturn("old");
		when(tokens.extractSessionId("token")).thenReturn("session");
		when(sets.isMember("session", "old")).thenReturn(true);
		var digests = Set.of("old", "replacement");
		when(sets.members("session")).thenReturn(digests);
		when(values.multiGet(digests)).thenReturn(Arrays.asList(null, owner));

		assertThrows(InvalidRefreshTokenException.class, () -> service.verifyUser("token"));

		verify(redis).delete(digests);
		verify(redis).delete("session");
		verify(sets).remove(owner, "session");
	}

	// POST /api/v1/auth/login, POST /api/v1/auth/refresh, POST /api/v1/users/changePassword
	@Test
	void set_storesDigestAndExpiresBothIndexes() {
		Duration ttl = Duration.ofHours(3);
		when(properties.ttl()).thenReturn(ttl);
		when(redis.opsForValue()).thenReturn(values);
		when(redis.opsForSet()).thenReturn(sets);
		when(tokens.hashRefreshToken("token")).thenReturn("digest");
		when(tokens.extractSessionId("token")).thenReturn("session");

		service.set(owner, "token");

		verify(values).set("digest", owner, ttl);
		verify(sets).add(owner, "session");
		verify(sets).add("session", "digest");
		verify(redis).expire(owner, ttl);
		verify(redis).expire("session", ttl);
	}

	// POST /api/v1/auth/forgot-password
	@Test
	void exceedingRequestLimitClearsOnlyRequestCounterAndStartsCooldown() {
		when(redis.opsForValue()).thenReturn(values);
		when(values.increment(startsWith("reset:request-count:"))).thenReturn(reset.requestLimit() + 1L);
		when(redis.hasKey(startsWith("reset:request-cooldown:"))).thenReturn(false, true);

		assertThrows(TooManyPasswordAttemptsException.class,
			() -> service.checkPasswordResetRequestLimit("alice@example.com"));
		assertThrows(TooManyPasswordAttemptsException.class,
			() -> service.checkPasswordResetRequestLimit("alice@example.com"));

		verify(values).setIfAbsent(startsWith("reset:request-cooldown:"), eq("1"), eq(reset.requestCooldown()));
		verify(values).increment(anyString());
		verify(redis).delete(startsWith("reset:request-count:"));
		verify(redis, never()).delete(codeKey);
	}

	@Test
	void saveResetCode_preservesVerificationAttempts() {
		when(redis.opsForValue()).thenReturn(values);
		when(encoder.encode("012345")).thenReturn("hash");

		service.saveResetCode(id, "012345");

		verify(values).set(codeKey, "hash", reset.codeTtl());
		verify(redis, never()).delete(attemptsKey);
		verifyNoMoreInteractions(values);
	}

	// POST /api/v1/auth/reset-password
	@Test
	void verifyAndConsumeResetCode_successfulCodeCannotBeReused() {
		when(redis.opsForValue()).thenReturn(values);
		when(values.get(codeKey)).thenReturn("hash").thenReturn(null);
		when(values.increment(attemptsKey)).thenReturn(1L);
		when(encoder.matches("012345", "hash")).thenReturn(true);
		when(values.getAndDelete(codeKey)).thenReturn("hash");

		assertTrue(service.verifyAndConsumeResetCode(id, "012345"));
		assertFalse(service.verifyAndConsumeResetCode(id, "012345"));
		verify(values).getAndDelete(codeKey);
	}

	@Test
	void verifyAndConsumeResetCode_correctLastGuessConsumesCode() {
		submitWrongGuesses(reset.verificationLimit() - 1);
		when(encoder.matches("012345", "hash")).thenReturn(true);
		when(values.getAndDelete(codeKey)).thenReturn("hash");

		assertTrue(service.verifyAndConsumeResetCode(id, "012345"));

		verify(values).getAndDelete(codeKey);
		verify(redis).delete(attemptsKey);
		verify(values, never()).setIfAbsent(anyString(), anyString(), any(Duration.class));
		verify(redis).expire(attemptsKey, reset.codeTtl());
	}

	@Test
	void missingCode_rejectsWithoutCountingAttempt() {
		when(redis.opsForValue()).thenReturn(values);
		assertFalse(service.verifyAndConsumeResetCode(id, "012345"));
		verify(values, never()).increment(attemptsKey);
		verifyNoInteractions(encoder);
	}

	@Test
	void finalWrongGuessClearsOnlyAttemptsAndStartsCooldown() {
		submitWrongGuesses(reset.verificationLimit() - 1);
		assertThrows(TooManyPasswordAttemptsException.class,
			() -> service.verifyAndConsumeResetCode(id, "999999"));
		verify(redis).delete(attemptsKey);
		verify(redis, never()).delete(codeKey);
		verify(values).setIfAbsent("reset:verification-cooldown:" + id, "1", reset.verificationCooldown());
		when(redis.hasKey("reset:verification-cooldown:" + id)).thenReturn(true);

		assertThrows(TooManyPasswordAttemptsException.class,
			() -> service.verifyAndConsumeResetCode(id, "012345"));

		verify(encoder, never()).matches("012345", "hash");
		verify(values, never()).getAndDelete(codeKey);
		verify(redis).expire(attemptsKey, reset.codeTtl());
	}

	@Test
	void matchingCode_alreadyConsumedByAnotherRequestFails() {
		when(redis.opsForValue()).thenReturn(values);
		when(values.get(codeKey)).thenReturn("hash");
		when(values.increment(attemptsKey)).thenReturn(2L);
		when(encoder.matches("012345", "hash")).thenReturn(true);
		when(values.getAndDelete(codeKey)).thenReturn(null);

		assertFalse(service.verifyAndConsumeResetCode(id, "012345"));
		verify(redis, never()).expire(eq(attemptsKey), any(Duration.class));
	}

	// POST /api/v1/auth/refresh
	@Test
	void revoke_onlyFirstClaimSucceeds() {
		when(redis.opsForValue()).thenReturn(values);
		when(tokens.hashRefreshToken("token")).thenReturn("digest");
		when(values.getAndDelete("digest")).thenReturn(owner, (String) null);
		service.revoke("token");
		assertThrows(InvalidRefreshTokenException.class, () -> service.revoke("token"));
	}

	// POST /api/v1/auth/logout, POST /api/v1/auth/reset-password, POST /api/v1/users/changePassword
	@Test
	void revokeAll_deletesOnlySessionsIndexedForCaller() {
		when(redis.opsForSet()).thenReturn(sets);
		when(redis.opsForValue()).thenReturn(values);
		when(sets.members(owner)).thenReturn(Set.of("first", "second"));
		for (String session : List.of("first", "second")) {
			var digests = Set.of(session + "-digest");
			when(sets.members(session)).thenReturn(digests);
			when(values.multiGet(digests)).thenReturn(List.of(owner));
		}

		service.revokeAll(id);

		for (String session : List.of("first", "second")) {
			verify(redis).delete(Set.of(session + "-digest"));
			verify(redis).delete(session);
			verify(sets).remove(owner, session);
		}
		verify(redis).delete(owner);
		verifyNoMoreInteractions(redis, sets, values);
	}

	// GET and PATCH /api/v1/users/me, POST /api/v1/users/changePassword, POST /api/v1/auth/logout
	@Test
	void isSessionActive_requiresLiveDigestOwnedByCaller() {
		when(redis.opsForSet()).thenReturn(sets);
		when(redis.opsForValue()).thenReturn(values);
		when(sets.members("session")).thenReturn(Set.of("digest"));
		when(values.multiGet(Set.of("digest"))).thenReturn(List.of(owner));

		assertTrue(service.isSessionActive(owner, "session"));
		assertFalse(service.isSessionActive(UUID.randomUUID().toString(), "session"));
		assertFalse(service.isSessionActive(owner, "missing"));
	}

	@Test
	void isSessionActive_rejectsSessionWithOnlyExpiredDigests() {
		when(redis.opsForSet()).thenReturn(sets);
		when(redis.opsForValue()).thenReturn(values);
		var digests = Set.of("expired", "revoked");
		when(sets.members("session")).thenReturn(digests);
		when(values.multiGet(digests)).thenReturn(Arrays.asList(null, null));

		assertFalse(service.isSessionActive(owner, "session"));
	}

	private void submitWrongGuesses(int count) {
		when(redis.opsForValue()).thenReturn(values);
		when(values.get(codeKey)).thenReturn("hash");
		var attempts = new java.util.concurrent.atomic.AtomicLong();
		when(values.increment(attemptsKey)).thenAnswer(call -> attempts.incrementAndGet());
		when(encoder.matches("999999", "hash")).thenReturn(false);

		for (int i = 0; i < count; i++) {
			assertFalse(service.verifyAndConsumeResetCode(id, "999999"));
		}
		verify(encoder, times(count)).matches("999999", "hash");
		verify(values, never()).getAndDelete(codeKey);
	}
}
