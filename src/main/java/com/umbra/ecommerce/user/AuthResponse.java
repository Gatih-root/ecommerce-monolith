package com.umbra.ecommerce.user;

public record AuthResponse(String token, String email, String fullName, String role) {

}
