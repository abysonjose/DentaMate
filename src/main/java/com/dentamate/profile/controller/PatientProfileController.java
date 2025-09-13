package com.dentamate.profile.controller;

import com.dentamate.profile.dto.PatientProfileDto;
import com.dentamate.profile.service.PatientProfileService;
import com.dentamate.profile.util.JwtUtils;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/profiles/patient")
public class PatientProfileController {

    private final PatientProfileService patientService;

    public PatientProfileController(PatientProfileService patientService) {
        this.patientService = patientService;
    }

    // A patient can only create their own profile
    @PostMapping("/me")
    @PreAuthorize("hasRole('Patient')")
    public ResponseEntity<PatientProfileDto> createMyProfile(
            @RequestHeader("Authorization") String token,
            @Valid @RequestBody PatientProfileDto createDto) {
        String userId = JwtUtils.getUserIdFromToken(token);
        PatientProfileDto createdProfile = patientService.createProfile(userId, createDto);
        return new ResponseEntity<>(createdProfile, HttpStatus.CREATED);
    }

    // A patient can only view their own profile
    @GetMapping("/me")
    @PreAuthorize("hasRole('Patient')")
    public ResponseEntity<PatientProfileDto> getMyProfile(@RequestHeader("Authorization") String token) {
        String userId = JwtUtils.getUserIdFromToken(token);
        return ResponseEntity.ok(patientService.getProfileByUserId(userId));
    }

    // A patient can only update their own profile
    @PutMapping("/me")
    @PreAuthorize("hasRole('Patient')")
    public ResponseEntity<PatientProfileDto> updateMyProfile(
            @RequestHeader("Authorization") String token,
            @Valid @RequestBody PatientProfileDto updateDto) {
        String userId = JwtUtils.getUserIdFromToken(token);
        return ResponseEntity.ok(patientService.updateProfile(userId, updateDto));
    }
}