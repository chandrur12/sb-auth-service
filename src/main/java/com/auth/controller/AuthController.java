package com.auth.controller;

import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import com.auth.dto.AuthResponse;
import com.auth.dto.RefreshTokenRequest;
import com.auth.dto.TokenValidationResponse;
import com.auth.model.User;
import com.auth.service.JwtService;
import com.auth.service.RefreshTokenService;
import com.auth.service.TokenBlacklistService;
import com.auth.service.UserService;

@RestController
public class AuthController {

	@Autowired
	public UserService userService;

	@Autowired
	private JwtService jwtService;

	@Autowired
	private TokenBlacklistService blacklistService;

	@Autowired
	private RefreshTokenService refreshTokenService;

	@PostMapping("/register")
	public ResponseEntity<?> register(@RequestBody User request) {

		Map<String, String> outputMap = userService.register(request);

		if (outputMap.containsKey("error")) {
			return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(outputMap);
		} else {
			return ResponseEntity.status(HttpStatus.CREATED).body(outputMap);
		}

	}

	@PostMapping("/login")
	public ResponseEntity<?> login(@RequestBody Map<String, String> credentials) {

		Map<String, String> outputMap = userService.login(credentials);

		if (outputMap.containsKey("error")) {
			return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(outputMap);
		} else {
			return ResponseEntity.status(HttpStatus.CREATED).body(outputMap);
		}

	}

	@PostMapping("/logout")
	public ResponseEntity<String> logout(@RequestHeader(value = "Authorization", required = false) String authHeader) {
		if (authHeader != null && authHeader.startsWith("Bearer ")) {
			String token = authHeader.substring(7);
			try {
				long expirationTimeMillis = jwtService.getExpirationTimeMillis(token);
				blacklistService.blacklistToken(token, expirationTimeMillis);
				return ResponseEntity.ok("Logged out successfully");
			} catch (Exception e) {
				e.printStackTrace();
				return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Invalid or already expired token");
			}
		}
		return ResponseEntity.status(HttpStatus.BAD_REQUEST).body("Missing Authorization header");
	}

	@GetMapping("/validate")
	public ResponseEntity<?> validateToken(@RequestHeader("Authorization") String authHeader) {
		if (authHeader != null && authHeader.startsWith("Bearer ")) {
			String token = authHeader.substring(7);

			// Call validateTokenGetClaims instead of isTokenValid
			TokenValidationResponse validationResponse = jwtService.validateTokenGetClaims(token);

			if (validationResponse != null && validationResponse.isValid()) {
				return ResponseEntity.ok(validationResponse);
			}
		}
		return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or expired token");
	}

	@GetMapping("/validate-get-claims")
	public ResponseEntity<?> validateTokenGEtClaims(@RequestHeader("Authorization") String authHeader) {
		if (authHeader != null && authHeader.startsWith("Bearer ")) {
			String token = authHeader.substring(7);
			TokenValidationResponse response = jwtService.validateTokenGetClaims(token);

			return ResponseEntity.ok(response);

		}
		return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Invalid or expired token");
	}

	// 2. REFRESH: Exchange valid Refresh Token for a new Access Token
	@PostMapping("/refresh")
	public ResponseEntity<?> refreshToken(@RequestBody RefreshTokenRequest request) {
		String requestRefreshToken = request.getRefreshToken();
		String username = refreshTokenService.validateAndGetUsername(requestRefreshToken);

		if (username == null) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
					.body("Invalid or expired refresh token. Please log in again.");
		}

		Map<String, String> outputMap = userService.findUser(username);

		// Rotate tokens: issue a new access token and a fresh refresh token
		refreshTokenService.deleteRefreshToken(requestRefreshToken);

		String newAccessToken = jwtService.generateToken(outputMap.get("username").toString(),
				outputMap.get("role").toString());
		String newRefreshToken = refreshTokenService.createRefreshToken(outputMap.get("username").toString());

		return ResponseEntity.ok(new AuthResponse(newAccessToken, newRefreshToken));
	}

}
