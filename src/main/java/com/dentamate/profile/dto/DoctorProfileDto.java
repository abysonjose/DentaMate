package com.dentamate.profile.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;
import lombok.Data;
import java.util.List;

/**
 * DTO for carrying Doctor profile data.
 * Used for API requests and responses to create or update doctor profiles.
 */
@Data
public class DoctorProfileDto {

    /**
     * The unique identifier linking to the main user account.
     * This is typically set by the system and not provided by the client.
     */
    private String userId;

    /**
     * The full name of the doctor.
     */
    @NotBlank(message = "Doctor's name cannot be blank")
    @Size(min = 3, max = 100, message = "Name must be between 3 and 100 characters")
    private String name;

    /**
     * The doctor's medical specialization (e.g., Orthodontics, Endodontics).
     */
    @NotBlank(message = "Specialization cannot be blank")
    private String specialization;

    /**
     * The doctor's academic and professional qualifications (e.g., "DDS, MSc").
     */
    @Size(max = 255, message = "Qualifications string is too long")
    private String qualifications;

    /**
     * [cite_start]The unique ID of the branch where the doctor works[cite: 72].
     * This helps in associating the doctor with a specific clinic location.
     */
    private String branchId;

    /**
     * A list of available time slots for appointments.
     * The format for each slot should be consistent (e.g., "MON_0900_1000").
     */
    @NotEmpty(message = "At least one time slot must be provided")
    private List<String> availableTimeSlots;
}