const User = require('../models/User.js');
const admin = require('../config/firebase');

// @desc    Create a staff user (by an admin)
// @route   POST /api/admin/staff
// @access  Private/Admin
const createStaff = async (req, res) => {
  try {
    const { name, email, password, role, phoneNumber } = req.body;

    // An admin can't create another Central Admin or Super Admin for security
    if (role === 'Central Admin' || role === 'Super Admin') {
      return res.status(400).json({ message: 'Cannot create another admin user.' });
    }

    // Check if user already exists in MongoDB
    const userExists = await User.findOne({ email });
    if (userExists) {
      return res.status(400).json({ message: 'User with this email already exists' });
    }

    let firebaseUid;

    try {
      // First create user in Firebase Auth
      const firebaseUser = await admin.auth().createUser({
        email: email,
        password: password,
        displayName: name,
        emailVerified: true // Admin-created users are verified by default
      });
      
      firebaseUid = firebaseUser.uid;

    } catch (firebaseError) {
      if (firebaseError.code === 'auth/email-already-exists') {
        return res.status(400).json({ message: 'Email already exists in Firebase Auth' });
      }
      if (firebaseError.code === 'auth/weak-password') {
        return res.status(400).json({ message: 'Password is too weak' });
      }
      throw firebaseError;
    }

    // Create user in MongoDB with Firebase UID
    const user = new User({
      firebaseUid: firebaseUid,
      name,
      email,
      role, // Role is taken from admin's input
      phoneNumber,
    });

    const createdUser = await user.save();
    
    res.status(201).json({
      _id: createdUser._id,
      name: createdUser.name,
      email: createdUser.email,
      role: createdUser.role,
      firebaseUid: createdUser.firebaseUid,
      message: 'Staff user created successfully in both Firebase and MongoDB!'
    });
    
  } catch (error) {
    console.error('Staff creation error:', error);
    
    // If MongoDB fails but Firebase succeeded, clean up Firebase user
    if (firebaseUid) {
      try {
        await admin.auth().deleteUser(firebaseUid);
      } catch (cleanupError) {
        console.error('Failed to cleanup Firebase user:', cleanupError);
      }
    }
    
    res.status(500).json({ message: 'Server error', error: error.message });
  }
};

// @desc    Get all users
// @route   GET /api/admin/users
// @access  Private/Admin
const getAllUsers = async (req, res) => {
  try {
    // Find all users but exclude their passwords from the result
    const users = await User.find({}).select('-password');
    res.json(users);
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
};

// @desc    Get user by ID
// @route   GET /api/admin/users/:id
// @access  Private/Admin
const getUserById = async (req, res) => {
  try {
    const user = await User.findById(req.params.id).select('-password');
    if (user) {
      res.json(user);
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
};

// @desc    Update user by ID
// @route   PUT /api/admin/users/:id
// @access  Private/Admin
const updateUserById = async (req, res) => {
  try {
    const user = await User.findById(req.params.id);

    if (user) {
      user.name = req.body.name || user.name;
      user.email = req.body.email || user.email;
      user.role = req.body.role || user.role;
      user.phoneNumber = req.body.phoneNumber || user.phoneNumber;

      const updatedUser = await user.save();
      res.json({
        _id: updatedUser._id,
        name: updatedUser.name,
        email: updatedUser.email,
        role: updatedUser.role,
      });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
};

// @desc    Delete user by ID
// @route   DELETE /api/admin/users/:id
// @access  Private/Admin
const deleteUserById = async (req, res) => {
  try {
    const user = await User.findById(req.params.id);

    if (user) {
      // Prevent the admin from deleting their own account
      if (user._id.equals(req.user._id)) {
          return res.status(400).json({ message: 'Cannot delete your own admin account.' });
      }

      // Delete from Firebase if firebaseUid exists
      if (user.firebaseUid) {
        try {
          await admin.auth().deleteUser(user.firebaseUid);
        } catch (firebaseError) {
          console.error('Failed to delete user from Firebase:', firebaseError);
          // Continue with MongoDB deletion even if Firebase deletion fails
        }
      }

      // Delete from MongoDB
      await user.deleteOne();
      res.json({ message: 'User removed successfully from both Firebase and MongoDB' });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    console.error('Delete user error:', error);
    res.status(500).json({ message: 'Server error' });
  }
};

module.exports = {
  createStaff,
  getAllUsers,
  getUserById,
  updateUserById,
  deleteUserById
};