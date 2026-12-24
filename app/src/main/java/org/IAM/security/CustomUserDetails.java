package org.IAM.security;

import java.util.Collection;
import java.util.List;
import java.util.UUID;

import org.IAM.repositories.User;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

public class CustomUserDetails implements UserDetails {
	private final UUID userId;
	private final String email;
	private final String password;
	private final boolean active;

	public CustomUserDetails(User user) {
		this.userId = user.getUserID();
		this.email = user.getEmail();
		this.password = user.getPassword();
		this.active = Boolean.TRUE.equals(user.getIsActive());
	}

	public UUID getUserId() {
		return userId;
	}

	@Override
	public Collection<? extends GrantedAuthority> getAuthorities() {
		return List.of(new SimpleGrantedAuthority("ROLE_USER"));
	}

	@Override
	public String getPassword() {
		return password;
	}

	@Override
	public String getUsername() {
		return email;
	}

	@Override
	public boolean isEnabled() {
		return active;
	}
}
