import "dotenv/config";
import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import { GoogleGenAI } from "@google/genai";

const app = express();
const PORT = process.env.PORT || 3000;

// Allow requests from your Render Static Site (and localhost for dev)
const allowedOrigins = [
  process.env.FRONTEND_URL,
  "http://localhost:5500",
  "http://127.0.0.1:5500",
].filter(Boolean);

app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error("Not allowed by CORS"));
    },
    credentials: true,
  }),
);

// IMPORTANT: Capture raw body for webhook HMAC signature verification
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  }),
);

// ==========================================
// 1. MONGODB ATLAS CONNECTION & SCHEMAS
// ==========================================
mongoose
  .connect(process.env.MONGODB_URI)
  .then(() => console.log("Connected to MongoDB Atlas"))
  .catch((err) => console.error("MongoDB connection error:", err));

const userSchema = new mongoose.Schema({
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true,
  },
  passwordHash: { type: String, required: true },
  name: { type: String, default: "" },
  freeTrialUsed: { type: Boolean, default: false },
  credits: { type: Number, default: 1 }, // 1 free simulation
  processedRefs: { type: [String], default: [] },
  subscriptionStatus: { type: String, enum: ["free", "pro"], default: "free" },
  subscriptionEndsAt: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now },
});

const simulationSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: "User",
    required: true,
    index: true,
  },
  setting: String,
  premise: String,
  durationMins: Number,
  transcript: Array,
  debrief: Object,
  createdAt: { type: Date, default: Date.now },
});

const User = mongoose.model("User", userSchema);
const Simulation = mongoose.model("Simulation", simulationSchema);

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

// ==========================================
// 2. AUTH MIDDLEWARE & ROUTES
// ==========================================
const requireAuth = (req, res, next) => {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Unauthorized" });

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
};

// Lightweight Health Check (Wakes up Render + reports DB status)
app.get("/api/health", (_req, res) => {
  res.json({
    status: "ok",
    dbReady: mongoose.connection.readyState === 1,
    provider: process.env.ACTIVE_PAYMENT_PROVIDER || "paystack",
    timestamp: Date.now(),
  });
});

app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password || password.length < 6) {
      return res
        .status(400)
        .json({ error: "Valid email and 6+ char password required." });
    }
    const existing = await User.findOne({ email });
    if (existing)
      return res.status(409).json({ error: "Email already registered." });

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({ email, passwordHash, name });
    const token = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: "30d" },
    );

    res.status(201).json({
      token,
      user: {
        id: user._id,
        email: user.email,
        name: user.name,
        credits: user.credits,
        subscriptionStatus: user.subscriptionStatus,
      },
    });
  } catch (err) {
    res.status(500).json({ error: "Registration failed." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return res.status(401).json({ error: "Invalid credentials." });
    }
    const token = jwt.sign(
      { id: user._id, email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: "30d" },
    );

    res.json({
      token,
      user: {
        id: user._id,
        email: user.email,
        name: user.name,
        credits: user.credits,
        subscriptionStatus: user.subscriptionStatus,
      },
    });
  } catch {
    res.status(500).json({ error: "Login failed." });
  }
});

app.get("/api/auth/me", requireAuth, async (req, res) => {
  const user = await User.findById(req.user.id).select("-passwordHash");
  if (!user) return res.status(404).json({ error: "User not found" });
  res.json({ user });
});

// ==========================================
// 3. GEMINI AI PROXY (ROLE-PLAY + DEBRIEF)
// ==========================================
app.post("/api/chat", requireAuth, async (req, res) => {
  try {
    const { systemPrompt, history } = req.body;
    const response = await ai.models.generateContent({
      model: "gemini-3.5-flash-lite",
      contents: history,
      config: { systemInstruction: systemPrompt },
    });
    res.json({ reply: response.text });
  } catch (err) {
    console.error("Gemini chat error:", err);
    res.status(500).json({ error: "AI partner failed to respond." });
  }
});

app.post("/api/debrief", requireAuth, async (req, res) => {
  try {
    const { prompt } = req.body;
    const response = await ai.models.generateContent({
      model: "gemini-3.5-flash-lite",
      contents: prompt,
      config: { responseMimeType: "application/json" },
    });
    res.json({ debrief: JSON.parse(response.text) });
  } catch (err) {
    console.error("Gemini debrief error:", err);
    res.status(500).json({ error: "Failed to generate debrief." });
  }
});

// ==========================================
// 4. SIMULATIONS CRUD (ENFORCES PAYWALL)
// ==========================================
app.get("/api/simulations", requireAuth, async (req, res) => {
  const sims = await Simulation.find({ userId: req.user.id })
    .sort({ createdAt: -1 })
    .limit(50);
  res.json({ simulations: sims });
});

app.post("/api/simulations", requireAuth, async (req, res) => {
  try {
    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ error: "User not found" });

    // Paywall check
    if (user.subscriptionStatus !== "pro" && user.credits <= 0) {
      return res.status(402).json({
        error: "PAYWALL_REQUIRED",
        message: "Free simulation used. Please upgrade.",
      });
    }

    const sim = await Simulation.create({
      userId: user._id,
      ...req.body,
    });

    // Deduct 1 credit if not on active Pro plan
    if (user.subscriptionStatus !== "pro") {
      user.credits = Math.max(0, user.credits - 1);
      user.freeTrialUsed = true;
      await user.save();
    }

    res.status(201).json({ simulation: sim, creditsRemaining: user.credits });
  } catch {
    res.status(500).json({ error: "Could not save simulation." });
  }
});

app.delete("/api/simulations/:id", requireAuth, async (req, res) => {
  await Simulation.deleteOne({ _id: req.params.id, userId: req.user.id });
  res.json({ deleted: true });
});

// ==========================================
// 5. SWAPPABLE PAYMENT ADAPTER
// ==========================================
const PLANS = {
  pack_5: {
    creditsToAdd: 5,
    paystackKobo: 3500 * 100,
    lsVariant: process.env.LEMONSQUEEZY_VARIANT_PACK,
  },
  pro_monthly: {
    creditsToAdd: 30,
    paystackKobo: 9500 * 100,
    lsVariant: process.env.LEMONSQUEEZY_VARIANT_PRO,
    isPro: true,
  },
};

app.post("/api/checkout", requireAuth, async (req, res) => {
  const { planId } = req.body;
  const plan = PLANS[planId];
  if (!plan) return res.status(400).json({ error: "Invalid planId" });

  const provider = (
    process.env.ACTIVE_PAYMENT_PROVIDER || "paystack"
  ).toLowerCase();

  try {
    if (provider === "paystack") {
      const psRes = await fetch(
        "https://api.paystack.co/transaction/initialize",
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            email: req.user.email,
            amount: plan.paystackKobo,
            callback_url: `${process.env.FRONTEND_URL}?payment=success`,
            metadata: { userId: req.user.id, planId },
          }),
        },
      );
      const data = await psRes.json();
      if (!data.status) throw new Error(data.message);
      return res.json({
        provider: "paystack",
        checkoutUrl: data.data.authorization_url,
      });
    }

    if (provider === "lemonsqueezy") {
      const lsRes = await fetch("https://api.lemonsqueezy.com/v1/checkouts", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${process.env.LEMONSQUEEZY_API_KEY}`,
          "Content-Type": "application/vnd.api+json",
          Accept: "application/vnd.api+json",
        },
        body: JSON.stringify({
          data: {
            type: "checkouts",
            attributes: {
              checkout_data: {
                email: req.user.email,
                custom: { user_id: req.user.id, plan_id: planId },
              },
            },
            relationships: {
              store: {
                data: {
                  type: "stores",
                  id: String(process.env.LEMONSQUEEZY_STORE_ID),
                },
              },
              variant: {
                data: { type: "variants", id: String(plan.lsVariant) },
              },
            },
          },
        }),
      });
      const data = await lsRes.json();
      return res.json({
        provider: "lemonsqueezy",
        checkoutUrl: data.data.attributes.url,
      });
    }

    res.status(400).json({ error: `Unsupported provider: ${provider}` });
  } catch (err) {
    console.error("Checkout error:", err);
    res.status(500).json({ error: "Could not initialize payment." });
  }
});

// Optional: Track processed references so webhook + verify never double-credit
// Add this field to userSchema:
// processedRefs: { type: [String], default: [] }

app.post("/api/payments/paystack/verify", requireAuth, async (req, res) => {
  try {
    const { reference } = req.body;
    if (!reference)
      return res.status(400).json({ error: "Missing transaction reference." });

    const verifyRes = await fetch(
      `https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`,
      {
        headers: { Authorization: `Bearer ${process.env.PAYSTACK_SECRET_KEY}` },
      },
    );
    const data = await verifyRes.json();

    if (!data.status || data.data?.status !== "success") {
      return res.status(400).json({ error: "Payment not verified yet." });
    }

    const { userId, planId } = data.data.metadata || {};
    if (String(userId) !== String(req.user.id)) {
      return res
        .status(403)
        .json({ error: "Transaction does not belong to this user." });
    }

    const user = await User.findById(req.user.id);
    if (!user) return res.status(404).json({ error: "User not found." });

    // Prevent double-crediting if webhook already processed this reference
    user.processedRefs = user.processedRefs || [];
    if (!user.processedRefs.includes(reference)) {
      const plan = PLANS[planId];
      if (plan) {
        user.credits += plan.creditsToAdd;
        if (plan.isPro) {
          user.subscriptionStatus = "pro";
          user.subscriptionEndsAt = new Date(
            Date.now() + 30 * 24 * 60 * 60 * 1000,
          );
        }
        user.processedRefs.push(reference);
        await user.save();
      }
    }

    res.json({
      user: {
        id: user._id,
        email: user.email,
        name: user.name,
        credits: user.credits,
        subscriptionStatus: user.subscriptionStatus,
      },
    });
  } catch (err) {
    console.error("Paystack verify error:", err);
    res.status(500).json({ error: "Could not verify Paystack payment." });
  }
});

// Unified Webhook Endpoint (Paystack & Lemon Squeezy)
app.post("/api/webhooks/payment", async (req, res) => {
  try {
    // 1) Paystack Webhook Verification
    const paystackSig = req.headers["x-paystack-signature"];
    if (paystackSig) {
      const hash = crypto
        .createHmac("sha512", process.env.PAYSTACK_SECRET_KEY)
        .update(req.rawBody)
        .digest("hex");

      if (hash !== paystackSig)
        return res.status(401).send("Invalid signature");

      if (req.body.event === "charge.success") {
        const { userId, planId } = req.body.data.metadata || {};
        await fulfillOrder(userId, planId);
      }
      return res.sendStatus(200);
    }

    // 2) Lemon Squeezy Webhook Verification
    const lsSig = req.headers["x-signature"];
    if (lsSig) {
      const digest = crypto
        .createHmac("sha256", process.env.LEMONSQUEEZY_WEBHOOK_SECRET)
        .update(req.rawBody)
        .digest("hex");

      if (digest !== lsSig) return res.status(401).send("Invalid signature");

      if (req.body.meta?.event_name === "order_created") {
        const { user_id, plan_id } = req.body.meta.custom_data || {};
        await fulfillOrder(user_id, plan_id);
      }
      return res.sendStatus(200);
    }

    res.sendStatus(400);
  } catch (err) {
    console.error("Webhook error:", err);
    res.sendStatus(500);
  }
});

async function fulfillOrder(userId, planId) {
  const plan = PLANS[planId];
  if (!userId || !plan) return;
  const user = await User.findById(userId);
  if (!user) return;

  user.credits += plan.creditsToAdd;
  if (plan.isPro) {
    user.subscriptionStatus = "pro";
    user.subscriptionEndsAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  }
  await user.save();
}

// Bind to 0.0.0.0 for Render
app.listen(PORT, "0.0.0.0", () => {
  console.log(`APEX SIM SERVER API listening on http://0.0.0.0:${PORT}`);
});
