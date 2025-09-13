package com.dentamate.profile.service;

import com.dentamate.profile.dto.PatientProfileDto;
import com.dentamate.profile.exception.DuplicateResourceException;
import com.dentamate.profile.exception.ResourceNotFoundException;
import com.dentamate.profile.model.PatientDetails;
import com.dentamate.profile.repository.PatientDetailsRepository;
import org.springframework.beans.BeanUtils;
import org.springframework.stereotype.Service;

@Service
public class PatientProfileService {

    private final PatientDetailsRepository patientRepository;

    public PatientProfileService(PatientDetailsRepository patientRepository) {
        this.patientRepository = patientRepository;
    }

    public PatientProfileDto getProfileByUserId(String userId) {
        PatientDetails details = patientRepository.findByUserId(userId)
                .orElseThrow(() -> new ResourceNotFoundException("Patient profile not found for user ID: " + userId));
        PatientProfileDto dto = new PatientProfileDto();
        BeanUtils.copyProperties(details, dto);
        return dto;
    }

    public PatientProfileDto createProfile(String userId, PatientProfileDto createDto) {
        if (patientRepository.existsByUserId(userId)) {
            throw new DuplicateResourceException("Profile already exists for user ID: " + userId);
        }

        PatientDetails newDetails = new PatientDetails();
        BeanUtils.copyProperties(createDto, newDetails);
        newDetails.setUserId(userId);

        PatientDetails savedDetails = patientRepository.save(newDetails);
        PatientProfileDto responseDto = new PatientProfileDto();
        BeanUtils.copyProperties(savedDetails, responseDto);
        return responseDto;
    }

    public PatientProfileDto updateProfile(String userId, PatientProfileDto updateDto) {
        PatientDetails existingDetails = patientRepository.findByUserId(userId)
                .orElseThrow(() -> new ResourceNotFoundException("Patient profile not found for user ID: " + userId));

        // Update fields
        existingDetails.setName(updateDto.getName());
        existingDetails.setPhoneNumber(updateDto.getPhoneNumber());
        existingDetails.setDateOfBirth(updateDto.getDateOfBirth());
        existingDetails.setAddress(updateDto.getAddress());
        existingDetails.setMedicalHistory(updateDto.getMedicalHistory());
        existingDetails.setCurrentMedications(updateDto.getCurrentMedications());

        PatientDetails updatedDetails = patientRepository.save(existingDetails);
        PatientProfileDto responseDto = new PatientProfileDto();
        BeanUtils.copyProperties(updatedDetails, responseDto);
        return responseDto;
    }
}