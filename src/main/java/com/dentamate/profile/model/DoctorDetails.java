package com.dentamate.profile.model;

import lombok.Data;
import lombok.EqualsAndHashCode;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;
import java.util.List;

@Data
@EqualsAndHashCode(callSuper = true)
@Document(collection = "doctor_details")
public class DoctorDetails extends BaseDocument {

    @Indexed(unique = true)
    private String userId; // Foreign key to the User in user-microservice

    private String name;
    private String specialization;
    private String qualifications;
    private String branchId; // To associate doctor with a clinic branch
    private List<String> availableTimeSlots;
}

// NOTE: You would create similar model classes for CashierDetails, PharmacistDetails, etc.