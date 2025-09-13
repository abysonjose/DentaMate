package com.dentamate.profile.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Past;
import jakarta.validation.constraints.Pattern;
import lombok.Data;
import java.time.LocalDate;
import java.util.List;

@Data
public class PatientProfileDto {
    private String userId;

    @NotBlank(message = "Name cannot be blank")
    private String name;

    @Past(message = "Date of birth must be in the past")
    private LocalDate dateOfBirth;

    @Pattern(regexp = "^\\d{10}$", message = "Phone number must be exactly 10 digits")
    private String phoneNumber;

    private String address;
    private List<String> medicalHistory;
    private List<String> currentMedications;
}