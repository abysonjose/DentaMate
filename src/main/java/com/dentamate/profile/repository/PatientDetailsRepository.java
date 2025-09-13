package com.dentamate.profile.repository;

import com.dentamate.profile.model.PatientDetails;
import org.springframework.data.mongodb.repository.MongoRepository;
import java.util.Optional;

public interface PatientDetailsRepository extends MongoRepository<PatientDetails, String> {
    Optional<PatientDetails> findByUserId(String userId);
    boolean existsByUserId(String userId);
}