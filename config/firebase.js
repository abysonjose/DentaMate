const admin = require('firebase-admin');
const path = require('path');

// Initialize Firebase Admin if not already initialized
if (!admin.apps.length) {
  try {
    const serviceAccount = require(path.join(__dirname, 'dentamate-59bcc-firebase-adminsdk-fbsvc-776c998378.json'));
    
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount),
      projectId: serviceAccount.project_id
    });
    console.log('Firebase Admin initialized successfully');
  } catch (error) {
    console.error('Error initializing Firebase Admin:', error);
    console.error('Make sure firebase-service-account.json is in the root of user-microservice directory');
    process.exit(1);
  }
}

module.exports = admin;