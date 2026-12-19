const admin = require("firebase-admin");

let firebaseReady = false;

function initFirebaseAdmin() {
  if (admin.apps.length > 0) {
    firebaseReady = true;
    return admin;
  }

  const { FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL, FIREBASE_PRIVATE_KEY } = process.env;

  if (FIREBASE_PROJECT_ID && FIREBASE_CLIENT_EMAIL && FIREBASE_PRIVATE_KEY) {
    admin.initializeApp({
      credential: admin.credential.cert({
        projectId: FIREBASE_PROJECT_ID,
        clientEmail: FIREBASE_CLIENT_EMAIL,
        privateKey: FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n")
      })
    });
    firebaseReady = true;
    console.log("Firebase Admin initialized.");
  } else {
    console.warn("Firebase Admin credentials missing — running in open/limited mode.");
  }

  return admin;
}

initFirebaseAdmin();

async function verifyToken(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;

  if (!firebaseReady) {
    req.user = { uid: "guest", role: "user", email: "guest@local" };
    return next();
  }

  if (!token) {
    return res.status(401).json({
      success: false,
      message: "Authorization token required."
    });
  }

  try {
    const decoded = await admin.auth().verifyIdToken(token);
    req.user = decoded;
    return next();
  } catch (error) {
    return res.status(401).json({
      success: false,
      message: "Invalid or expired authentication token."
    });
  }
}

async function requireAdmin(req, res, next) {
  if (!firebaseReady) {
    return res.status(503).json({
      success: false,
      message: "Admin routes require Firebase Admin credentials."
    });
  }

  if (!req.user || !req.user.uid) {
    return res.status(401).json({
      success: false,
      message: "Authentication required."
    });
  }

  try {
    const doc = await admin.firestore().collection("users").doc(req.user.uid).get();
    if (!doc.exists || doc.data().role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Admin access required."
      });
    }
    return next();
  } catch (error) {
    return res.status(500).json({
      success: false,
      message: "Failed to verify admin privileges."
    });
  }
}

module.exports = { admin, verifyToken, requireAdmin, isFirebaseReady: () => firebaseReady };
