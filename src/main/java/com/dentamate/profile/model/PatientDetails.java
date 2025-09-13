package com.dentamate.profile.model;

import lombok.Data;
import lombok.EqualsAndHashCode;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;
import java.time.LocalDate;
import java.util.List;

@Data
@EqualsAndHashCode(callSuper = true)
@Document(collection = "patient_details")
public class PatientDetails extends BaseDocument {

    @Indexed(unique = true)
    private String userId; // Foreign key to the User in user-microservice

    private String name;
    private LocalDate dateOfBirth;
    private String phoneNumber;
    private String address;
    private List<String> medicalHistory;
    private List<String> currentMedications;
}