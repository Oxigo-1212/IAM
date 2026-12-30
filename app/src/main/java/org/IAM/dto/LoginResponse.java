package org.IAM.dto;

public record LoginResponse(String accessToken, String refreshToken, String tokenType){}
