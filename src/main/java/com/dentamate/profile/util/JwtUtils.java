package com.dentamate.profile.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.List;

@Component
public class JwtUtils {

    private static Key key;

    public JwtUtils(@Value("${jwt.secret}") String secret) {
        JwtUtils.key = Keys.hmacShaKeyFor(secret.getBytes());
    }

    public static Claims extractAllClaims(String token) {
        String cleanToken = token.startsWith("Bearer ") ? token.substring(7) : token;
        return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(cleanToken).getBody();
    }

    public static String getUserIdFromToken(String token) {
        return extractAllClaims(token).get("id", String.class);
    }

    public static String getRoleFromToken(String token) {
        return extractAllClaims(token).get("role", String.class);
    }
}