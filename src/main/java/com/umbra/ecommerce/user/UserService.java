package com.umbra.ecommerce.user;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.umbra.ecommerce.common.JwtService;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class UserService {
	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final JwtService jwtService;
	private final AuthenticationManager authenticationManager;

	public AuthResponse register(RegisterRequest request) {
		
		User user= User.builder()
				.fullName(request.fullName())
				.email(request.email())
				.password(passwordEncoder.encode(request.password()))
				.role(Role.ROLE_USER)
				.build();
		User savedUser= userRepository.save(user);
		String token = jwtService.generateToken(savedUser);
		
		return new AuthResponse(token, savedUser.getEmail(), savedUser.getFullName(), savedUser.getRole().name());
		
	}
	 public AuthResponse login(LoginRequest request) {
	        authenticationManager.authenticate(
	                new UsernamePasswordAuthenticationToken(request.email(), request.password())
	        );

	        User user = userRepository.findByEmail(request.email())
	                .orElseThrow(() -> new IllegalArgumentException("Invalid email or password"));

	        String token = jwtService.generateToken(user);

	        return new AuthResponse(token, user.getEmail(),user.getFullName(), user.getRole().name());
	    }
	
	

}
