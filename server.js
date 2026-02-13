import express from "express";
import cookieParser from "cookie-parser";
import jwt from "jsonwebtoken";
import requestLogger from "./middleware/logger.js";
import authMiddleware from "./middleware/auth.js";

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "default-secret-key";

// In-memory stores
const loginSessions = {};
const otpStore = {};

// Middleware
app.use(express.json());
app.use(cookieParser()); // 🔥 REQUIRED
app.use(requestLogger);

app.get("/", (req, res) => {
  res.json({
    challenge: "Completed the Authentication Flow",
    message: "Looking forward to Internship.",
  });
});

// ======================
// TASK 1: LOGIN
// ======================
app.post("/auth/login", (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: "Email and password required" });
  }

  const loginSessionId = Math.random().toString(36).substring(7);
  const otp = Math.floor(100000 + Math.random() * 900000).toString();

  loginSessions[loginSessionId] = {
    email,
    createdAt: Date.now(),
    expiresAt: Date.now() + 2 * 60 * 1000,
  };

  otpStore[loginSessionId] = otp;

  // 🔥 REQUIRED BY ASSIGNMENT
  console.log(`[OTP] Session ${loginSessionId} generated: ${otp}`);

  res.json({
    message: "OTP sent",
    loginSessionId,
  });
});

// ======================
// TASK 2: VERIFY OTP
// ======================
app.post("/auth/verify-otp", (req, res) => {
  const { loginSessionId, otp } = req.body;

  if (!loginSessionId || !otp) {
    return res.status(400).json({ error: "loginSessionId and otp required" });
  }

  const session = loginSessions[loginSessionId];

  if (!session) {
    return res.status(401).json({ error: "Invalid session" });
  }

  if (Date.now() > session.expiresAt) {
    return res.status(401).json({ error: "Session expired" });
  }

  // 🔥 FIX: string comparison
  if (otp !== otpStore[loginSessionId]) {
    return res.status(401).json({ error: "Invalid OTP" });
  }

  res.cookie("session_token", loginSessionId, {
    httpOnly: true,
    maxAge: 15 * 60 * 1000,
  });

  delete otpStore[loginSessionId];

  res.json({ message: "OTP verified" });
});

// ======================
// TASK 3: ISSUE JWT
// ======================
app.post("/auth/token", (req, res) => {
  const sessionToken = req.cookies.session_token;

  if (!sessionToken) {
    return res.status(401).json({ error: "Session cookie missing" });
  }

  const session = loginSessions[sessionToken];

  if (!session) {
    return res.status(401).json({ error: "Invalid session" });
  }

  const accessToken = jwt.sign(
    { email: session.email },
    JWT_SECRET,
    { expiresIn: "15m" }
  );

  res.json({
    access_token: accessToken,
  });
});

// ======================
// TASK 4: PROTECTED ROUTE
// ======================
app.get("/protected", authMiddleware, (req, res) => {
  res.json({
    message: "Access granted",
    user: req.user,
    success_flag: `FLAG-${Buffer.from(
      req.user.email + "_COMPLETED_ASSIGNMENT"
    ).toString("base64")}`,
  });
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
