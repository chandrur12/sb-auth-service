package com.auth.controller;

import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/sbservice1")
public class SBService1Controller {

	@Autowired
	private Environment environment;

	@PostMapping("/save")
	public ResponseEntity<String> save(@RequestBody Map<String, Object> request) {
		String port = environment.getProperty("local.server.port");

		
		Integer  s=Integer.parseInt("abc");
		System.out.println("Request received in SBService1Controller: " + request + " -- "
				+ "Handled by sb-aws-service1 on port: " + port);
	
		return ResponseEntity.ok(request.toString() + " -- " + "Handled by sb-aws-service1 on port: " + port);
	}

}
