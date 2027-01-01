package org.IAM.config;

import java.util.Base64;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.IAM.service.RedisService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

@Configuration
@EnableConfigurationProperties(JwtProperties.class)
public class JwtConfig {
	private final SecretKey secretKey;

	public JwtConfig(@Value("${iam.jwt.secret}") String base64secret){
		byte[] keyBytes = Base64.getDecoder().decode(base64secret);
		if(keyBytes.length < 32) {
			throw new IllegalArgumentException("Invalid signing key");
		}
		secretKey = new SecretKeySpec(keyBytes, "HmacSHA256");
}

	@Bean
	public JwtEncoder jwtEncoder(){
		return NimbusJwtEncoder.withSecretKey(secretKey).build();
	}

	@Bean
	@ConditionalOnProperty(name = "iam.keycloak.enabled", havingValue = "false", matchIfMissing = true)
	public JwtDecoder jwtDecoder(){
		return NimbusJwtDecoder.withSecretKey(secretKey).build();
}

	public JwtDecoder jwtDecoder(RedisService redisService) {
		NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(secretKey).build();
		OAuth2TokenValidator<Jwt> sessionValidator = jwt -> {
			String userId = jwt.getSubject();
			String sessionId = jwt.getClaimAsString("sid");
			if (userId != null && !userId.isBlank() && sessionId != null && !sessionId.isBlank()
					&& redisService.isSessionActive(userId, sessionId)) {
				return OAuth2TokenValidatorResult.success();
			}
			return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
		};

		decoder.setJwtValidator(JwtValidators.createDefaultWithValidators(sessionValidator));
		return decoder;
	}

	@Bean
	@ConditionalOnProperty(name = "iam.keycloak.enabled", havingValue = "true")
	public JwtDecoder keyCloakJwtDecoder(
			@Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuerUri) {
		return JwtDecoders.fromIssuerLocation(issuerUri);
	}
}
