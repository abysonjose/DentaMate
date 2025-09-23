const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const User = require('../models/User.js');
const admin = require('../config/firebase');
require('dotenv').config();

const seedAdmin = async (standalone = false) => {
  try {
    // Only connect if running standalone
    if (standalone) {
      await mongoose.connect(process.env.MONGODB_URI);
      console.log('Connected to MongoDB for admin seeding...');
    }

    // Check if admin already exists in MongoDB
    const existingAdmin = await User.findOne({ role: 'Super Admin' });
    if (existingAdmin) {
      console.log('Admin user already exists in MongoDB. Skipping seed.');
      if (standalone) process.exit(0);
      return;
    }

    // Admin data
    const adminData = {
      name: 'Super Admin',
      email: 'admin@dentamate.com',
      password: 'Admin@123456',
      role: 'Super Admin',
      phoneNumber: '9999999999'
    };

    let firebaseUid;

    try {
      // First, create user in Firebase Auth
      const firebaseUser = await admin.auth().createUser({
        email: adminData.email,
        password: adminData.password,
        displayName: adminData.name,
        emailVerified: true
      });
      
      firebaseUid = firebaseUser.uid;
      console.log('Admin user created in Firebase Auth with UID:', firebaseUid);

    } catch (firebaseError) {
      if (firebaseError.code === 'auth/email-already-exists') {
        // User exists in Firebase, get their UID
        const existingFirebaseUser = await admin.auth().getUserByEmail(adminData.email);
        firebaseUid = existingFirebaseUser.uid;
        console.log('Admin user already exists in Firebase Auth with UID:', firebaseUid);
      } else {
        console.error('Firebase error:', firebaseError);
        throw firebaseError;
      }
    }

    // Create admin user in MongoDB with Firebase UID
    const mongoUser = new User({
      firebaseUid: firebaseUid,
      name: adminData.name,
      email: adminData.email,
      password: null, // No password needed since Firebase handles auth
      role: adminData.role,
      phoneNumber: adminData.phoneNumber
    });

    await mongoUser.save();

    console.log('Admin user created successfully in both Firebase and MongoDB!');
    console.log('Email: admin@dentamate.com');
    console.log('Password: Admin@123456');
    console.log('Role: Super Admin');
    console.log('Firebase UID:', firebaseUid);

    if (standalone) process.exit(0);
  } catch (error) {
    console.error('Error seeding admin:', error);
    if (standalone) process.exit(1);
    throw error;
  }
};

// Run the seed if called directly
if (require.main === module) {
  seedAdmin(true);
}

module.exports = seedAdmin;