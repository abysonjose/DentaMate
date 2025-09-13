package com.dentamate.profile.service;

import com.dentamate.profile.dto.DoctorProfileDto;
import com.dentamate.profile.exception.DuplicateResourceException;
import com.dentamate.profile.exception.ResourceNotFoundException;
import com.dentamate.profile.model.DoctorDetails;
import com.dentamate.profile.repository.DoctorDetailsRepository;
import org.springframework.beans.BeanUtils;
import org.springframework.stereotype.Service;

/**
 * Service class containing business logic for Doctor Profile operations.
 */
@Service
public class DoctorProfileService {

    private final DoctorDetailsRepository doctorRepository;

    public DoctorProfileService(DoctorDetailsRepository doctorRepository) {
        this.doctorRepository = doctorRepository;
    }

    /**
     * Retrieves a doctor's profile based on their user ID.
     *
     * @param userId The ID of the user.
     * @return The corresponding DoctorProfileDto.
     * @throws ResourceNotFoundException if no profile is found for the given userId.
     */
    public DoctorProfileDto getProfileByUserId(String userId) {
        DoctorDetails details = findDoctorByUserId(userId);
        return convertToDto(details);
    }

    /**
     * Creates a new profile for a doctor.
     *
     * @param userId The ID of the user creating the profile.
     * @param createDto The DTO containing the profile information.
     * @return The created DoctorProfileDto.
     * @throws DuplicateResourceException if a profile already exists for the given userId.
     */
    public DoctorProfileDto createProfile(String userId, DoctorProfileDto createDto) {
        if (doctorRepository.existsByUserId(userId)) {
            throw new DuplicateResourceException("Doctor profile already exists for user ID: " + userId);
        }

        DoctorDetails newDetails = new DoctorDetails();
        BeanUtils.copyProperties(createDto, newDetails);
        newDetails.setUserId(userId);

        DoctorDetails savedDetails = doctorRepository.save(newDetails);
        return convertToDto(savedDetails);
    }

    /**
     * Updates an existing doctor's profile.
     *
     * @param userId The ID of the user whose profile is being updated.
     * @param updateDto The DTO containing the updated information.
     * @return The updated DoctorProfileDto.
     * @throws ResourceNotFoundException if no profile is found for the given userId.
     */
    public DoctorProfileDto updateProfile(String userId, DoctorProfileDto updateDto) {
        DoctorDetails existingDetails = findDoctorByUserId(userId);

        // Update mutable fields
        existingDetails.setName(updateDto.getName());
        existingDetails.setSpecialization(updateDto.getSpecialization());
        existingDetails.setQualifications(updateDto.getQualifications());
        existingDetails.setBranchId(updateDto.getBranchId());
        existingDetails.setAvailableTimeSlots(updateDto.getAvailableTimeSlots());

        DoctorDetails updatedDetails = doctorRepository.save(existingDetails);
        return convertToDto(updatedDetails);
    }

    // --- Helper Methods ---

    /**
     * Finds a DoctorDetails entity by userId or throws an exception.
     *
     * @param userId The user ID to search for.
     * @return The found DoctorDetails entity.
     */
    private DoctorDetails findDoctorByUserId(String userId) {
        return doctorRepository.findByUserId(userId)
                .orElseThrow(() -> new ResourceNotFoundException("Doctor profile not found for user ID: " + userId));
    }

    /**
     * Converts a DoctorDetails entity to a DoctorProfileDto.
     *
     * @param entity The DoctorDetails entity.
     * @return The corresponding DoctorProfileDto.
     */
    private DoctorProfileDto convertToDto(DoctorDetails entity) {
        DoctorProfileDto dto = new DoctorProfileDto();
        BeanUtils.copyProperties(entity, dto);
        return dto;
    }
}