package com.auth.service;

import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.auth.dto.TokenValidationResponse;
import com.auth.repository.UserRepository;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

    private final UserRepository userRepository;

    @Autowired
    private TokenBlacklistService blacklistService;

    @Value("${jwt.secret}")
    private String secretKey;

    @Value("${jwt.expiration}")
    private long expirationMs;

    JwtService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public String generateToken(String username, String role) {
        return Jwts.builder()
                .subject(username)
                .claim("role", role)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + expirationMs))
                .signWith(getSigningKey())
                .compact();
    }

    public boolean isTokenValid(String token) {
        try {
            if (blacklistService.isBlacklisted(token)) {
                return false;
            }
            Claims claims = extractAllClaims(token);
            return !isTokenExpired(claims);
        } catch (JwtException | IllegalArgumentException e) {
            return false;
        }
    }

    public TokenValidationResponse validateTokenGetClaims(String token) {
        try {
            // 1. Reject immediately if user has logged out
            if (blacklistService.isBlacklisted(token)) {
                System.out.println("Token is blacklisted (user logged out)");
                return null;
            }

            // 2. Verify signature and extract claims
            Claims claims = extractAllClaims(token);
            String username = claims.getSubject();
            String role = claims.get("role", String.class);

            return new TokenValidationResponse(true, username, role);

        } catch (JwtException | IllegalArgumentException e) {
            System.out.println("Exception while Extracting claims: " + e.getMessage());
            return null;
        }
    }

    public long getExpirationTimeMillis(String token) {
        return extractAllClaims(token).getExpiration().getTime();
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private boolean isTokenExpired(Claims claims) {
        return claims.getExpiration().before(new Date());
    }

    private SecretKey getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey.trim());
        return Keys.hmacShaKeyFor(keyBytes);
    }
}
