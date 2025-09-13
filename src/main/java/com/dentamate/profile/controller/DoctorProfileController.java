package com.dentamate.profile.controller;

import com.dentamate.profile.dto.DoctorProfileDto;
import com.dentamate.profile.service.DoctorProfileService;
import com.dentamate.profile.util.JwtUtils;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/**
 * Controller for handling Doctor profile operations.
 * All endpoints are secured and require the user to have the 'Doctor' role.
 */
@RestController
@RequestMapping("/api/profiles/doctor")
public class DoctorProfileController {

    private final DoctorProfileService doctorService;

    public DoctorProfileController(DoctorProfileService doctorService) {
        this.doctorService = doctorService;
    }

    /**
     * Creates a profile for the currently authenticated doctor.
     *
     * @param token The JWT token from the Authorization header.
     * @param createDto The doctor profile data.
     * @return The created doctor profile with a 201 status code.
     */
    @PostMapping("/me")
    @PreAuthorize("hasRole('Doctor')")
    public ResponseEntity<DoctorProfileDto> createMyProfile(
            @RequestHeader("Authorization") String token,
            @Valid @RequestBody DoctorProfileDto createDto) {
        String userId = JwtUtils.getUserIdFromToken(token);
        DoctorProfileDto createdProfile = doctorService.createProfile(userId, createDto);
        return new ResponseEntity<>(createdProfile, HttpStatus.CREATED);
    }

    /**
     * Retrieves the profile of the currently authenticated doctor.
     *
     * @param token The JWT token from the Authorization header.
     * @return The doctor's profile.
     */
    @GetMapping("/me")
    @PreAuthorize("hasRole('Doctor')")
    public ResponseEntity<DoctorProfileDto> getMyProfile(@RequestHeader("Authorization") String token) {
        String userId = JwtUtils.getUserIdFromToken(token);
        return ResponseEntity.ok(doctorService.getProfileByUserId(userId));
    }

    /**
     * Updates the profile of the currently authenticated doctor.
     *
     * @param token The JWT token from the Authorization header.
     * @param updateDto The updated profile data.
     * @return The updated doctor's profile.
     */
    @PutMapping("/me")
    @PreAuthorize("hasRole('Doctor')")
    public ResponseEntity<DoctorProfileDto> updateMyProfile(
            @RequestHeader("Authorization") String token,
            @Valid @RequestBody DoctorProfileDto updateDto) {
        String userId = JwtUtils.getUserIdFromToken(token);
        return ResponseEntity.ok(doctorService.updateProfile(userId, updateDto));
    }
}