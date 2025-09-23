const User = require('../models/User.js');
const bcrypt = require('bcryptjs');
const admin = require('../config/firebase');

const firebaseLogin = async (req, res) => {
  try {
    const { idToken } = req.body;

    if (!idToken) {
      return res.status(400).json({ message: 'ID token is required' });
    }

    // Verify Firebase ID token
    const decodedToken = await admin.auth().verifyIdToken(idToken);

    // Check if user exists in MongoDB using Firebase UID
    let user = await User.findOne({ firebaseUid: decodedToken.uid });
    
    if (!user) {
      // Check if user exists by email (for migration scenarios)
      user = await User.findOne({ email: decodedToken.email });
      
      if (!user) {
        // User must be created by admin - no auto-creation
        return res.status(401).json({ 
          message: 'User not found. Please contact an administrator to create your account.' 
        });
      } else {
        // Update existing user with Firebase UID
        user.firebaseUid = decodedToken.uid;
        await user.save();
      }
    }

    // Return user data (frontend will use idToken for subsequent requests)
    res.json({
      _id: user._id,
      name: user.name,
      email: user.email,
      role: user.role,
      firebaseUid: user.firebaseUid,
      message: 'Login successful'
    });

  } catch (error) {
    console.error('Firebase login error:', error);
    res.status(401).json({ message: 'Invalid Firebase token', error: error.message });
  }
};


// Registration functionality removed - users are created by admins only

// Note: loginUser is replaced by firebaseLogin
// Frontend should use Firebase Client SDK to authenticate and send idToken to firebaseLogin endpoint

// @desc    Get user profile
// @route   GET /api/users/profile
// @access  Private
const getUserProfile = async (req, res) => {
  try {
    // The 'protect' middleware already found the user and attached it to the request.
    const user = await User.findById(req.user._id);

    if (user) {
      res.json({
        _id: user._id,
        name: user.name,
        email: user.email,
        role: user.role,
        phoneNumber: user.phoneNumber,
      });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
};

// @desc    Update user profile
// @route   PUT /api/users/profile
// @access  Private
const updateUserProfile = async (req, res) => {
  try {
    const user = await User.findById(req.user._id);

    if (user) {
      // Update the fields if they are provided in the request body
      user.name = req.body.name || user.name;
      user.phoneNumber = req.body.phoneNumber || user.phoneNumber;

      // Check if a new password is provided and update it
      if (req.body.password) {
        // Note: The pre-save hook in User.js will automatically hash this
        user.password = req.body.password;
      }

      const updatedUser = await user.save();

      res.json({
        _id: updatedUser._id,
        name: updatedUser.name,
        email: updatedUser.email,
        role: updatedUser.role,
        phoneNumber: updatedUser.phoneNumber,
        message: 'Profile updated successfully!'
      });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    // Handle validation errors specifically
    if (error.name === 'ValidationError') {
        return res.status(400).json({ message: error.message });
    }
    res.status(500).json({ message: 'Server error' });
  }
};

// @desc    Delete user profile
// @route   DELETE /api/users/profile
// @access  Private
const deleteUserProfile = async (req, res) => {
  try {
    // Find the user by the ID from the token
    const user = await User.findById(req.user._id);

    if (user) {
      await user.deleteOne(); // Mongoose 6+ uses deleteOne() on the document
      res.json({ message: 'User account deleted successfully' });
    } else {
      res.status(404).json({ message: 'User not found' });
    }
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
};

// @desc    Check if email exists in database
// @route   POST /api/users/check-email
// @access  Public
const checkEmail = async (req, res) => {
  try {
    const { email } = req.body;
    
    if (!email) {
      return res.status(400).json({ message: 'Email is required' });
    }

    const user = await User.findOne({ email: email.toLowerCase() });
    
    res.json({ exists: !!user });
  } catch (error) {
    console.error('Check email error:', error);
    res.status(500).json({ message: 'Server error while checking email' });
  }
};

module.exports = {
  firebaseLogin,
  getUserProfile,
  updateUserProfile,
  deleteUserProfile,
  checkEmail
};