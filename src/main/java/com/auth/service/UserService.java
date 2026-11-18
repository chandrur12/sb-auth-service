package com.auth.service;

import java.util.Map;

import com.auth.model.User;

public interface UserService {

	public Map<String, String> register(User request);

	public Map<String, String> findUser(String username);

	public Map<String, String> login(Map<String, String> credentials);

}
