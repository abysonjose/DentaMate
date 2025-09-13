package com.dentamate.profile.controller;

import com.dentamate.profile.dto.PatientProfileDto;
import com.dentamate.profile.service.PatientProfileService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/admin/profiles")
@PreAuthorize("hasRole('Central Admin')") // Secure all endpoints in this controller
public class ProfileAdminController {

    private final PatientProfileService patientService;
    // Inject other services like DoctorProfileService here

    public ProfileAdminController(PatientProfileService patientService) {
        this.patientService = patientService;
    }

    // Admin can get any patient's profile by their user ID
    @GetMapping("/patient/{userId}")
    public ResponseEntity<PatientProfileDto> getPatientProfile(@PathVariable String userId) {
        return ResponseEntity.ok(patientService.getProfileByUserId(userId));
    }
    
    // Add similar endpoints for other roles (e.g., GET /doctor/{userId})
}