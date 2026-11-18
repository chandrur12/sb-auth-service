package com.auth.service;

import java.util.concurrent.TimeUnit;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

@Service
public class TokenBlacklistService {

    private static final String BLACKLIST_PREFIX = "blacklist:";

    @Autowired
    private StringRedisTemplate redisTemplate;

	public void blacklistToken(String token, long expirationTimeMillis) {
		long remainingMillis = expirationTimeMillis - System.currentTimeMillis();
		if (remainingMillis > 0) {
		 redisTemplate.opsForValue().set(BLACKLIST_PREFIX + token, "logged_out", remainingMillis,
					TimeUnit.MILLISECONDS);
			
			
		}
	}

    public boolean isBlacklisted(String token) {
        return Boolean.TRUE.equals(redisTemplate.hasKey(BLACKLIST_PREFIX + token));
    }
}
