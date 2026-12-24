package org.IAM.dto;

public record LoginResponse(String accesstoken, String refreshToken, String tokenType){}
