const admin = require('../config/firebase');
const User = require('../models/User.js');

// Middleware to protect routes by verifying Firebase ID token
const protect = async (req, res, next) => {
  let token;

  if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
    try {
      // Get token from header (e.g., "Bearer <firebase-id-token>")
      token = req.headers.authorization.split(' ')[1];

      // Verify the Firebase ID token
      const decodedToken = await admin.auth().verifyIdToken(token);
      
      // Get user from MongoDB using the Firebase UID
      req.user = await User.findOne({ firebaseUid: decodedToken.uid }).select('-password');
      
      if (!req.user) {
        return res.status(401).json({ 
          message: 'User not found in database. Please ensure the user is properly registered.' 
        });
      }
      
      // Attach Firebase token info to request for additional use if needed
      req.firebaseToken = decodedToken;
      
      next(); // Move on to the next step
    } catch (error) {
      console.error('Token verification error:', error);
      
      // Handle different types of Firebase token errors
      if (error.code === 'auth/id-token-expired') {
        return res.status(401).json({ 
          message: 'Token expired. Please refresh your session.' 
        });
      } else if (error.code === 'auth/argument-error') {
        return res.status(401).json({ 
          message: 'Invalid token format.' 
        });
      } else {
        return res.status(401).json({ 
          message: 'Not authorized, token verification failed' 
        });
      }
    }
  } else {
    return res.status(401).json({ message: 'Not authorized, no token provided' });
  }
};

// Middleware to authorize based on role (updated to accept both Super Admin and Central Admin)
const authorizeAdmin = (req, res, next) => {
    // We check the user object that was attached in the 'protect' middleware
    if (req.user && (req.user.role === 'Central Admin' || req.user.role === 'Super Admin')) {
        next();
    } else {
        res.status(403).json({ message: 'Not authorized as an admin' }); // 403 Forbidden
    }
};

module.exports = { protect, authorizeAdmin };