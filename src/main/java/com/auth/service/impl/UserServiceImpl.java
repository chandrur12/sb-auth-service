package com.auth.service.impl;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import com.auth.model.User;
import com.auth.repository.UserRepository;
import com.auth.service.JwtService;
import com.auth.service.RefreshTokenService;
import com.auth.service.UserService;

@Service
public class UserServiceImpl implements UserService {

	private final UserRepository userRepository;
	private final JwtService jwtService;
	private final 	RefreshTokenService refreshTokenService;
	private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

	public UserServiceImpl(UserRepository userRepository, JwtService jwtService , RefreshTokenService refreshTokenService) {
		this.userRepository = userRepository;
		this.jwtService = jwtService;
		this.refreshTokenService = refreshTokenService;
	}

	@Override
	public Map<String, String> register(User request) {

		Map<String, String> outputMap = new HashMap<>();
		if (request == null || request.getUsername() == null || request.getPassword() == null) {
			outputMap.put("error", "Username password cannot be null");
			return outputMap;
		}
		if (userRepository.existsByUsername(request.getUsername())) {

			outputMap.put("error", "Username is already taken");
			return outputMap;
		}

		// Encrypt password before storing in MySQL
		request.setPassword(passwordEncoder.encode(request.getPassword()));

		// Default to ROLE_USER if no role is provided
		if (request.getRole() == null || request.getRole().isBlank()) {
			request.setRole("ROLE_USER");
		} else if (!request.getRole().startsWith("ROLE_")) {
			request.setRole("ROLE_" + request.getRole().toUpperCase());
		}

		userRepository.save(request);
		outputMap.put("message", "User registered successfully");

		return outputMap;

	}

	@Override
	public Map<String, String> login(Map<String, String> credentials) {

		Map<String, String> outputMap = new HashMap<>();

		String username = credentials.get("username");
		String rawPassword = credentials.get("password");

		Optional<User> userOpt = userRepository.findByUsername(username);

		if (userOpt.isPresent() && passwordEncoder.matches(rawPassword, userOpt.get().getPassword())) {
			User user = userOpt.get();
			String accessToken = jwtService.generateToken(user.getUsername(), user.getRole());
			
	        String refreshToken = refreshTokenService.createRefreshToken(user.getUsername());

	        
			outputMap = Map.of("accessToken", accessToken, "username", user.getUsername(), "role", user.getRole(),"refreshToken", refreshToken);

			return outputMap;
		}

		outputMap.put("error", "Invalid username or password");
		return outputMap;

	}

	@Override
	public Map<String, String> findUser(String username) {

		User user = userRepository.findByUsername(username).orElseThrow(() -> new RuntimeException("User not found"));
		Map<String, String> outputMap = new HashMap<>();
		outputMap.put("username", user.getUsername());
		outputMap.put("role", user.getRole());

		return outputMap;
	}


}
