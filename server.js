const path = require("path");
require("dotenv").config({ path: path.join(__dirname, ".env"), override: true });
const crypto = require("crypto");
const fs = require("fs");
const fsp = require("fs/promises");
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const multer = require("multer");

const app = express();

const PORT = Number(process.env.PORT || 4000);
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "http://127.0.0.1:5500";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const COOKIE_NAME = "th_admin_session";

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "site-data.json");
const UPLOAD_DIR = path.join(__dirname, "uploads");
const FRONTEND_DIR = path.join(__dirname, "..");

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!fs.existsSync(DATA_FILE)) {
  fs.writeFileSync(
    DATA_FILE,
    JSON.stringify({ texts: {}, images: {}, dishes: [] }, null, 2),
    "utf8"
  );
}

// Serialize file writes so concurrent edits never corrupt site-data.json
let writeQueue = Promise.resolve();
function enqueueWrite(task) {
  writeQueue = writeQueue.then(task, task);
  return writeQueue;
}

async function readSiteData() {
  const raw = await fsp.readFile(DATA_FILE, "utf8");
  const parsed = JSON.parse(raw);
  return {
    texts: parsed.texts && typeof parsed.texts === "object" ? parsed.texts : {},
    images: parsed.images && typeof parsed.images === "object" ? parsed.images : {},
    dishes: Array.isArray(parsed.dishes) ? parsed.dishes : []
  };
}

async function writeSiteData(data) {
  const tempFile = `${DATA_FILE}.${process.pid}.tmp`;
  await fsp.writeFile(tempFile, JSON.stringify(data, null, 2), "utf8");
  await fsp.rename(tempFile, DATA_FILE);
}

// Signed session token helpers
function signSession(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifySession(token) {
  if (!token || typeof token !== "string" || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  const expectedSig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(payload)
    .digest("base64url");

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch (_) {
    return null;
  }
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireAdmin(req, res, next) {
  const session = verifySession(req.cookies[COOKIE_NAME]);
  if (!session || session.role !== "admin") {
    return res.status(401).json({ error: "Admin authentication required" });
  }
  req.admin = session;
  next();
}

// Multer setup for image uploads
const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || "").toLowerCase();
    const safeExt = [".jpg", ".jpeg", ".png", ".webp", ".gif", ".avif"].includes(ext)
      ? ext
      : ".jpg";
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString("hex")}${safeExt}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5 MB
  fileFilter: (_req, file, cb) => {
    if (file.mimetype && file.mimetype.startsWith("image/")) {
      cb(null, true);
    } else {
      cb(new Error("Only image files are allowed"));
    }
  }
});

// Middleware
const allowedOrigins = FRONTEND_ORIGIN.split(",")
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      const isLocalhost = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
      if (allowedOrigins.includes(origin) || isLocalhost) {
        return cb(null, true);
      }
      cb(new Error(`Not allowed by CORS: ${origin}`));
    },
    credentials: true
  })
);
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use("/uploads", express.static(UPLOAD_DIR));
app.use(express.static(FRONTEND_DIR));

// Auth routes
app.post("/api/admin/login", (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!ADMIN_EMAIL || !ADMIN_PASSWORD) {
    return res.status(500).json({ error: "Admin credentials not configured on server" });
  }

  const emailMatch = timingSafeEqualStr(email, ADMIN_EMAIL);
  const passMatch = timingSafeEqualStr(password, ADMIN_PASSWORD);

  if (!emailMatch || !passMatch) {
    return res.status(401).json({ error: "Invalid email or password" });
  }

  const token = signSession({
    email: ADMIN_EMAIL,
    role: "admin",
    exp: Date.now() + 1000 * 60 * 60 * 24 * 7 // 7 days
  });

  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 24 * 7,
    path: "/"
  });

  res.json({ ok: true, role: "admin", email: ADMIN_EMAIL });
});

app.post("/api/admin/logout", (_req, res) => {
  res.clearCookie(COOKIE_NAME, { path: "/" });
  res.json({ ok: true });
});

app.get("/api/admin/session", (req, res) => {
  const session = verifySession(req.cookies[COOKIE_NAME]);
  if (!session || session.role !== "admin") {
    return res.json({ authenticated: false, role: null });
  }
  res.json({ authenticated: true, role: "admin", email: session.email });
});

// Public read endpoint
app.get("/api/site-data", async (_req, res) => {
  try {
    const data = await readSiteData();
    res.json(data);
  } catch (err) {
    res.status(500).json({ error: "Failed to read site data" });
  }
});

// Admin-only full update (texts, images, dishes)
app.put("/api/site-data", requireAdmin, async (req, res) => {
  try {
    const updated = await enqueueWrite(async () => {
      const current = await readSiteData();
      const next = {
        texts:
          req.body?.texts && typeof req.body.texts === "object"
            ? { ...current.texts, ...req.body.texts }
            : current.texts,
        images:
          req.body?.images && typeof req.body.images === "object"
            ? { ...current.images, ...req.body.images }
            : current.images,
        dishes: Array.isArray(req.body?.dishes) ? req.body.dishes : current.dishes
      };
      await writeSiteData(next);
      return next;
    });
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: "Failed to save site data" });
  }
});

// Admin-only update dish (name, price, category, spice, image, description, special)
app.put("/api/dishes/:id", requireAdmin, async (req, res) => {
  const dishId = req.params.id;
  const { name, category, price, spice, image, description, special } = req.body || {};

  try {
    const updated = await enqueueWrite(async () => {
      const current = await readSiteData();
      const idx = current.dishes.findIndex((d) => d.id === dishId);
      if (idx === -1) {
        return null;
      }

      const existing = current.dishes[idx];
      current.dishes[idx] = {
        ...existing,
        name: name !== undefined ? String(name).trim() : existing.name,
        category: category !== undefined ? String(category).trim() : existing.category,
        price: price !== undefined ? String(price).trim() : existing.price,
        spice:
          spice !== undefined
            ? Math.min(4, Math.max(1, Number(spice) || existing.spice || 1))
            : existing.spice,
        image: image !== undefined ? String(image).trim() : existing.image,
        description:
          description !== undefined ? String(description).trim() : existing.description,
        special: special !== undefined ? Boolean(special) : existing.special
      };

      await writeSiteData(current);
      return current;
    });

    if (!updated) {
      return res.status(404).json({ error: "Dish not found" });
    }
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: "Failed to update dish" });
  }
});

// Admin-only add dish
app.post("/api/dishes", requireAdmin, async (req, res) => {
  const { name, category, price, spice, image, description, special } = req.body || {};
  if (!name || !category || !price || !image || !description) {
    return res.status(400).json({ error: "Missing required dish fields" });
  }

  try {
    const result = await enqueueWrite(async () => {
      const current = await readSiteData();
      const dish = {
        id: `dish-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`,
        name: String(name).trim(),
        category: String(category).trim(),
        price: String(price).trim(),
        spice: Math.min(4, Math.max(1, Number(spice) || 1)),
        image: String(image).trim(),
        description: String(description).trim(),
        special: Boolean(special)
      };
      current.dishes.push(dish);
      await writeSiteData(current);
      return { dish, data: current };
    });
    res.status(201).json(result);
  } catch (err) {
    res.status(500).json({ error: "Failed to add dish" });
  }
});

// Admin-only delete dish
app.delete("/api/dishes/:id", requireAdmin, async (req, res) => {
  const dishId = req.params.id;
  try {
    const updated = await enqueueWrite(async () => {
      const current = await readSiteData();
      current.dishes = current.dishes.filter((d) => d.id !== dishId);
      await writeSiteData(current);
      return current;
    });
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: "Failed to delete dish" });
  }
});

app.put("/api/dishes/:id", requireAdmin, async (req, res) => {
  const dishId = req.params.id;
  const { name, category, price, spice, image, description, special } = req.body || {};

  try {
    const updated = await enqueueWrite(async () => {
      const current = await readSiteData();
      const idx = current.dishes.findIndex((d) => d.id === dishId);
      if (idx === -1) return null;

      const existing = current.dishes[idx];
      current.dishes[idx] = {
        ...existing,
        name: name !== undefined ? String(name).trim() : existing.name,
        category: category !== undefined ? String(category).trim() : existing.category,
        price: price !== undefined ? String(price).trim() : existing.price,
        spice:
          spice !== undefined
            ? Math.min(4, Math.max(1, Number(spice) || existing.spice || 1))
            : existing.spice,
        image: image !== undefined ? String(image).trim() : existing.image,
        description:
          description !== undefined ? String(description).trim() : existing.description,
        special: special !== undefined ? Boolean(special) : existing.special
      };

      await writeSiteData(current);
      return current;
    });

    if (!updated) {
      return res.status(404).json({ error: "Dish not found" });
    }
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: "Failed to update dish" });
  }
});

// Admin-only image upload
app.post("/api/upload", requireAdmin, upload.single("image"), (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: "No image file provided" });
  }
  res.status(201).json({
    url: `/uploads/${req.file.filename}`
  });
});

// Error handler
app.use((err, _req, res, _next) => {
  res.status(400).json({ error: err.message || "Request error" });
});

app.listen(PORT, () => {
  console.log(`Admin backend running at http://localhost:${PORT}`);
  console.log(
    `Loaded admin config -> email: ${ADMIN_EMAIL || "(missing)"}, password set: ${Boolean(ADMIN_PASSWORD)}`
  );
});