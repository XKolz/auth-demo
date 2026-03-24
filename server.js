const express = require("express");
const session = require("express-session");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const app = express();
app.use(express.json());
app.use(cookieParser());

// --- DEMO USER ---
const USER = {
  id: 1,
  email: "test@mail.com",
  password: "pass123",
  name: "Test User",
};

// --- SESSION SETUP ---
app.use(
  session({
    secret: "session_secret_change_me",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      // secure: true, // enable in production with HTTPS
      maxAge: 1000 * 60 * 60, // 1 hour
    },
  }),
);

// jwt secret and expiration
const JWT_SECRET = "jwt_secret_change_me";
const JWT_EXPIRES_IN = "1h";

// SESSION AUTH ROUTES

// Login with session
app.post("/session/login", (req, res) => {
  const { email, password } = req.body;

  if (email !== USER.email || password !== USER.password) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  // Store user info in the session
  req.session.user = { id: USER.id, email: USER.email, name: USER.name };

  return res.json({
    message: "Logged in with SESSION",
    sessionUser: req.session.user,
  });
});

// Session-protected route
app.get("/session/me", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({ message: "Not authenticated (session)" });
  }

  return res.json({
    message: "You are authenticated via SESSION",
    user: req.session.user,
  });
});

// Logout session
app.post("/session/logout", (req, res) => {
  req.session.destroy((err) => {
    if (err) return res.status(500).json({ message: "Logout failed" });
    res.clearCookie("connect.sid");
    return res.json({ message: "Logged out (session)" });
  });
});

// JWT AUTH ROUTES

// Login with JWT
app.post("/jwt/login", (req, res) => {
  const { email, password } = req.body;

  if (email !== USER.email || password !== USER.password) {
    return res.status(401).json({ message: "Invalid credentials" });
  }

  const payload = { sub: USER.id, email: USER.email, name: USER.name };
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });

  return res.json({
    message: "Logged in with JWT",
    token,
  });
});

// JWT middleware
function requireJwt(req, res, next) {
  const auth = req.headers.authorization;

  if (!auth || !auth.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Missing Bearer token" });
  }

  const token = auth.split(" ")[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (e) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}

// JWT-protected route
app.get("/jwt/me", requireJwt, (req, res) => {
  return res.json({
    message: "You are authenticated via JWT",
    user: req.user,
  });
});

// “Logout” for JWT (stateless)
app.post("/jwt/logout", (req, res) => {
  return res.json({
    message:
      "JWT logout = client deletes token (or use blacklist/refresh rotation)",
  });
});

// home route
app.get("/", (req, res) => {
  res.send("Auth demo running. Use /session/* or /jwt/* routes.");
});

const PORT = 4000;
app.listen(PORT, () =>
  console.log(`Server running on http://localhost:${PORT}`),
);
