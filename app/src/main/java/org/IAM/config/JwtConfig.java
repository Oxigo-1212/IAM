package org.IAM.config;

import java.util.Base64;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtEncoder;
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

	@Bean
	@ConditionalOnProperty(name = "iam.keycloak.enabled", havingValue = "true")
	public JwtDecoder keyCloakJwtDecoder(
			@Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuerUri) {
		return JwtDecoders.fromIssuerLocation(issuerUri);
	}
}
