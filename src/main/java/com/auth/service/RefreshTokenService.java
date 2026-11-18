package com.auth.service;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.util.UUID;
import java.util.concurrent.TimeUnit;

@Service
public class RefreshTokenService {

    private static final String REFRESH_PREFIX = "refresh_token:";

    @Value("${jwt.refresh.expiration}")
    private long refreshExpirationMs;

    @Autowired
    private StringRedisTemplate redisTemplate;

    public String createRefreshToken(String username) {
        String refreshToken = UUID.randomUUID().toString();
        redisTemplate.opsForValue().set(
                REFRESH_PREFIX + refreshToken,
                username,
                refreshExpirationMs,
                TimeUnit.MILLISECONDS
        );
        return refreshToken;
    }

    public String validateAndGetUsername(String refreshToken) {
        // Returns the stored username if valid, or null if expired/revoked
        return redisTemplate.opsForValue().get(REFRESH_PREFIX + refreshToken);
    }

    public void deleteRefreshToken(String refreshToken) {
        if (refreshToken != null && !refreshToken.isBlank()) {
            redisTemplate.delete(REFRESH_PREFIX + refreshToken);
        }
    }
}
