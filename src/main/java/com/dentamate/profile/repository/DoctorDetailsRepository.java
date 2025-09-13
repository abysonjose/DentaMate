package com.dentamate.profile.repository;

import com.dentamate.profile.model.DoctorDetails;
import org.springframework.data.mongodb.repository.MongoRepository;
import java.util.Optional;

public interface DoctorDetailsRepository extends MongoRepository<DoctorDetails, String> {
    Optional<DoctorDetails> findByUserId(String userId);
    boolean existsByUserId(String userId);
}