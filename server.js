const path = require("path");
require("dotenv").config({ path: path.join(__dirname, ".env"), override: false });
const crypto = require("crypto");
const fs = require("fs");
const fsp = require("fs/promises");
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const multer = require("multer");

const app = express();

const IS_PROD = process.env.NODE_ENV === "production";
const PORT = Number(process.env.PORT || 4000);
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || "http://127.0.0.1:5500";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const COOKIE_NAME = "th_admin_session";

// In production the secrets must be set, otherwise logins break on every restart
if (IS_PROD && (!process.env.SESSION_SECRET || !ADMIN_EMAIL || !ADMIN_PASSWORD)) {
  console.error("Missing SESSION_SECRET, ADMIN_EMAIL or ADMIN_PASSWORD environment variable.");
  process.exit(1);
}

// Render (and most hosts) sit behind a proxy; needed for secure cookies
app.set("trust proxy", 1);

// To keep data and photos across redeploys, attach a persistent volume and set DATA_ROOT
// to its mount path (for example /data). Otherwise they are stored next to this file.
const DATA_ROOT = process.env.DATA_ROOT || __dirname;
const DATA_DIR = path.join(DATA_ROOT, "data");
const DATA_FILE = path.join(DATA_DIR, "site-data.json");
const UPLOAD_DIR = path.join(DATA_ROOT, "uploads");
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
    dishes: Array.isArray(parsed.dishes) ? parsed.dishes : [],
    categories: Array.isArray(parsed.categories) ? parsed.categories : [],
    faqs: Array.isArray(parsed.faqs) ? parsed.faqs : [],
    menu:
      parsed.menu && Array.isArray(parsed.menu.categories) && Array.isArray(parsed.menu.dishes)
        ? parsed.menu
        : null
  };
}

// Validate and clean the menu sent by the admin page
function cleanMenu(body) {
  const cats = Array.isArray(body?.categories) ? body.categories : null;
  const dishes = Array.isArray(body?.dishes) ? body.dishes : null;
  if (!cats || !dishes) throw new Error("categories and dishes lists are required");
  if (cats.length > 40) throw new Error("Too many categories (max 40)");
  if (dishes.length > 500) throw new Error("Too many dishes (max 500)");

  const str = (v, max) => String(v == null ? "" : v).trim().slice(0, max);
  const seenCats = new Set();
  const categories = cats.map((c) => {
    const k = str(c && c.k, 40).toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");
    const t = str(c && c.t, 60);
    if (!k || !t || k === "all") throw new Error("Every category needs a name");
    if (seenCats.has(k)) throw new Error(`Duplicate category: ${t}`);
    seenCats.add(k);
    return { k, t, d: str(c.d, 200), sv: str(c.sv, 40) };
  });

  const seenIds = new Set();
  const cleanDishes = dishes.map((d, i) => {
    const n = str(d && d.n, 80);
    if (!n) throw new Error("Every dish needs a name");
    const p = Number(d.p);
    if (!Number.isFinite(p) || p < 0 || p > 1000000) throw new Error(`Invalid price for ${n}`);
    const c = str(d.c, 40).toLowerCase();
    if (!seenCats.has(c)) throw new Error(`Unknown category for ${n}`);
    const img = str(d.img, 300);
    if (img && !/^(images\/|\/uploads\/|https?:\/\/)/i.test(img)) {
      throw new Error(`Invalid picture address for ${n}`);
    }
    let id = str(d.id, 60).replace(/[^A-Za-z0-9_-]/g, "") || `dish-${Date.now()}-${i}`;
    while (seenIds.has(id)) id += "x";
    seenIds.add(id);
    const sp = ["Mild", "Medium", "Hot"].includes(d.sp) ? d.sp : "";
    return { id, n, p: Math.round(p), c, img, sp, s: d.s ? 1 : 0, d: str(d.d, 400) };
  });

  const texts = {};
  if (body.texts && typeof body.texts === "object") {
    ["allTitle", "allDesc", "results", "resultsSearch", "none", "placeholder"].forEach((key) => {
      const v = str(body.texts[key], 200);
      if (v) texts[key] = v;
    });
  }

  return { categories, dishes: cleanDishes, texts };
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

  const sigBuf = Buffer.from(sig || "");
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

// Cookie settings: the site (Vercel) and this server (Render) are on different
// domains, so in production the cookie must be SameSite=None + Secure.
const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: IS_PROD ? "none" : "lax",
  secure: IS_PROD,
  path: "/"
};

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
  .map((s) => s.trim().replace(/\/+$/, ""))
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      const isLocalhost = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
      if (allowedOrigins.includes(origin) || (!IS_PROD && isLocalhost)) {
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
// Only serve the website files from here when running locally.
// In production the website lives on Vercel, and ".." must never be exposed.
if (!IS_PROD) {
  app.use(express.static(FRONTEND_DIR));
}

app.get("/healthz", (_req, res) => res.json({ ok: true }));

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
    ...COOKIE_OPTIONS,
    maxAge: 1000 * 60 * 60 * 24 * 7
  });

  res.json({ ok: true, role: "admin", email: ADMIN_EMAIL });
});

app.post("/api/admin/logout", (_req, res) => {
  res.clearCookie(COOKIE_NAME, COOKIE_OPTIONS);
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

// Public: the menu (categories + dishes) shown on the menu page
app.get("/api/menu", async (_req, res) => {
  try {
    const data = await readSiteData();
    res.set("Cache-Control", "no-store");
    res.json({ menu: data.menu });
  } catch (err) {
    res.status(500).json({ error: "Failed to read menu" });
  }
});

// Admin-only: save the whole menu (add / edit / delete dishes and categories)
app.put("/api/menu", requireAdmin, async (req, res) => {
  let clean;
  try {
    clean = cleanMenu(req.body);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
  try {
    const menu = await enqueueWrite(async () => {
      const current = await readSiteData();
      current.menu = clean;
      await writeSiteData(current);
      return clean;
    });
    res.json({ menu });
  } catch (err) {
    res.status(500).json({ error: "Failed to save menu" });
  }
});

// Admin-only full update (texts, images, dishes)
app.put("/api/site-data", requireAdmin, async (req, res) => {
  try {
    const updated = await enqueueWrite(async () => {
      const current = await readSiteData();
      const next = {
        ...current,
        texts:
          req.body?.texts && typeof req.body.texts === "object"
            ? { ...current.texts, ...req.body.texts }
            : current.texts,
        images:
          req.body?.images && typeof req.body.images === "object"
            ? { ...current.images, ...req.body.images }
            : current.images,
        dishes: Array.isArray(req.body?.dishes) ? req.body.dishes : current.dishes,
        categories: Array.isArray(req.body?.categories) ? req.body.categories : current.categories,
        faqs: Array.isArray(req.body?.faqs) ? req.body.faqs : current.faqs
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
  console.log(`Admin backend running on port ${PORT} (${IS_PROD ? "production" : "development"})`);
  console.log(
    `Loaded admin config -> email set: ${Boolean(ADMIN_EMAIL)}, password set: ${Boolean(ADMIN_PASSWORD)}`
  );
});
