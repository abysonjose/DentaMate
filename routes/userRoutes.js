const express = require('express');
const router = express.Router();
const { firebaseLogin, getUserProfile, updateUserProfile, deleteUserProfile, checkEmail } = require('../controllers/userController.js');
const { protect } = require('../middleware/authMiddleware.js');

// Login route
router.post('/firebase-login', firebaseLogin);

// Email check route (public)
router.post('/check-email', checkEmail);

// --- Protected Routes ---
// The 'protect' middleware will run before the controller function for these routes
router.route('/profile')
  .get(protect, getUserProfile)
  .put(protect, updateUserProfile)
  .delete(protect, deleteUserProfile);

module.exports = router;