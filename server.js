require("dotenv").config();
const express = require("express");
const admin = require("firebase-admin");
const nodemailer = require("nodemailer");
const crypto = require("crypto");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

const PORT = process.env.PORT || 3000;
const BASE_URL = requiredEnv("BASE_URL").replace(/\/$/, "");
const SMTP_USER = requiredEnv("SMTP_USER");
const SMTP_APP_PASSWORD = requiredEnv("SMTP_APP_PASSWORD");
const DATABASE_URL = requiredEnv("FIREBASE_DATABASE_URL");
const SERVICE_ACCOUNT_JSON = requiredEnv("FIREBASE_SERVICE_ACCOUNT_JSON");

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable: ${name}`);
  return value;
}

let serviceAccount;
try {
  serviceAccount = JSON.parse(SERVICE_ACCOUNT_JSON);
} catch {
  throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON must contain valid JSON.");
}

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
  databaseURL: DATABASE_URL
});

const db = admin.database();
const mailer = nodemailer.createTransport({
  service: "gmail",
  auth: { user: SMTP_USER, pass: SMTP_APP_PASSWORD }
});

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function makeId() {
  return crypto.randomUUID().replace(/-/g, "");
}

async function requireFirebaseUser(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const match = header.match(/^Bearer (.+)$/i);
    if (!match) return res.status(401).json({ error: "Missing Firebase ID token." });

    const decoded = await admin.auth().verifyIdToken(match[1]);
    if (!decoded.uid || !decoded.email) {
      return res.status(401).json({ error: "Your account must have a registered email." });
    }

    req.firebaseUser = decoded;
    next();
  } catch (error) {
    console.error("Token verification failed:", error.message);
    return res.status(401).json({ error: "Invalid or expired login session. Sign in again." });
  }
}

// Start an email-authorization request. This does NOT process real money.
app.post("/api/payment-authorizations", requireFirebaseUser, async (req, res) => {
  try {
    const uid = req.firebaseUser.uid;
    const email = req.firebaseUser.email;
    const amount = Number(req.body.amount);
    const senderComment = String(req.body.senderComment || "").trim().slice(0, 500);

    if (!Number.isFinite(amount) || amount < 10 || amount > 500000) {
      return res.status(400).json({ error: "Amount must be between 10 and 500000." });
    }

    const authorizationId = makeId();
    const rawToken = crypto.randomBytes(32).toString("hex");
    const tokenHash = sha256(rawToken);
    const now = Date.now();
    const expiresAt = now + 15 * 60 * 1000;

    const record = {
      authorizationId,
      userId: uid,
      userEmail: email,
      amount,
      senderComment,
      status: "PENDING",
      createdAt: admin.database.ServerValue.TIMESTAMP,
      expiresAt
    };

    await db.ref(`PaymentAuthorizations/${uid}/${authorizationId}`).set(record);
    await db.ref(`AuthorizationTokens/${tokenHash}`).set({
      userId: uid,
      authorizationId,
      expiresAt
    });

    const approvalUrl = `${BASE_URL}/approve?token=${encodeURIComponent(rawToken)}`;
    const html = `
      <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:24px">
        <h2>Payment Authorization Request</h2>
        <p>A simulated payment authorization was requested for your Blood Donor Management account.</p>
        <p><b>Amount:</b> ৳${amount.toFixed(2)}</p>
        <p><b>Account:</b> ${escapeHtml(email)}</p>
        <p>This is a DEMO authorization only. No money will be transferred.</p>
        <p>The link expires in 15 minutes.</p>
        <p><a href="${approvalUrl}" style="display:inline-block;background:#b71c1c;color:white;padding:13px 22px;text-decoration:none;border-radius:6px">Review Authorization</a></p>
        <p>If you did not request this, ignore this email.</p>
      </div>`;

    try {
      await mailer.sendMail({
        from: `"Blood Donor Management" <${SMTP_USER}>`,
        to: email,
        subject: "Authorize your simulated payment",
        html
      });
    } catch (mailError) {
      console.error("Email send failed:", mailError);
      await db.ref(`PaymentAuthorizations/${uid}/${authorizationId}/status`).set("EMAIL_FAILED");
      await db.ref(`AuthorizationTokens/${tokenHash}`).remove();
      return res.status(502).json({ error: "Could not send authorization email. Check SMTP settings." });
    }

    return res.json({
      authorizationId,
      status: "PENDING",
      message: "Authorization email sent. Open your email and approve it."
    });
  } catch (error) {
    console.error("Create authorization error:", error);
    return res.status(500).json({ error: "Could not create authorization request." });
  }
});

// GET only displays a confirmation page. Email security scanners cannot approve by opening the link.
app.get("/approve", async (req, res) => {
  const token = String(req.query.token || "");
  if (!/^[a-f0-9]{64}$/i.test(token)) {
    return res.status(400).send(simplePage("Invalid link", "This authorization link is invalid."));
  }

  const tokenHash = sha256(token);
  const snap = await db.ref(`AuthorizationTokens/${tokenHash}`).get();
  if (!snap.exists()) {
    return res.status(410).send(simplePage("Link unavailable", "This link may have expired or already been used."));
  }

  const info = snap.val();
  if (Date.now() > Number(info.expiresAt)) {
    await db.ref(`AuthorizationTokens/${tokenHash}`).remove();
    return res.status(410).send(simplePage("Link expired", "Please return to the app and request a new authorization email."));
  }

  return res.send(`
    <!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Approve simulated payment</title></head>
    <body style="font-family:Arial,sans-serif;max-width:520px;margin:40px auto;padding:20px">
      <h2>Approve simulated payment?</h2>
      <p>Press the button below only if you requested this authorization.</p>
      <p><b>This is a demo only. No money will be transferred.</b></p>
      <form method="POST" action="/approve">
        <input type="hidden" name="token" value="${escapeHtml(token)}">
        <button type="submit" style="background:#b71c1c;color:white;border:0;padding:14px 22px;border-radius:6px;font-size:16px">
          APPROVE AUTHORIZATION
        </button>
      </form>
    </body></html>`);
});

// Actual approval happens only after the user presses the POST form button.
app.post("/approve", async (req, res) => {
  try {
    const token = String(req.body.token || "");
    if (!/^[a-f0-9]{64}$/i.test(token)) {
      return res.status(400).send(simplePage("Invalid link", "This authorization link is invalid."));
    }

    const tokenHash = sha256(token);
    const tokenRef = db.ref(`AuthorizationTokens/${tokenHash}`);
    const tokenSnap = await tokenRef.get();
    if (!tokenSnap.exists()) {
      return res.status(410).send(simplePage("Link unavailable", "This link may have expired or already been used."));
    }

    const tokenInfo = tokenSnap.val();
    if (Date.now() > Number(tokenInfo.expiresAt)) {
      await tokenRef.remove();
      return res.status(410).send(simplePage("Link expired", "Return to the app and request a new email."));
    }

    const authRef = db.ref(`PaymentAuthorizations/${tokenInfo.userId}/${tokenInfo.authorizationId}`);
    let claimed = false;

    await authRef.transaction(current => {
      if (!current || current.status !== "PENDING" || Date.now() > Number(current.expiresAt)) {
        return;
      }
      claimed = true;
      current.status = "APPROVING";
      current.approvedAt = Date.now();
      return current;
    });

    if (!claimed) {
      return res.status(409).send(simplePage("Already processed", "This authorization was already used or is no longer pending."));
    }

    const authSnap = await authRef.get();
    const authorization = authSnap.val();
    const transactionId = "DEMO-" + makeId().slice(0, 12).toUpperCase();

    const paymentRecord = {
      paymentId: tokenInfo.authorizationId,
      transactionId,
      userId: authorization.userId,
      userEmail: authorization.userEmail,
      amount: authorization.amount,
      method: "bKash_DEMO",
      status: "SIMULATED_SUCCESS",
      demo: true,
      paymentType: "SIMULATED",
      createdAt: admin.database.ServerValue.TIMESTAMP
    };
    if (authorization.senderComment) paymentRecord.senderComment = authorization.senderComment;

    await db.ref(`DemoPayments/${authorization.userId}/${tokenInfo.authorizationId}`).set(paymentRecord);
    await authRef.update({
      status: "APPROVED",
      transactionId,
      completedAt: admin.database.ServerValue.TIMESTAMP
    });
    await tokenRef.remove();

    return res.send(simplePage(
      "Authorization successful",
      "Your simulated payment has been approved. Return to the app to see SIMULATED SUCCESS. No money was transferred."
    ));
  } catch (error) {
    console.error("Approval error:", error);
    return res.status(500).send(simplePage("Error", "We could not complete this authorization. Please contact the app administrator."));
  }
});

// The app polls this endpoint to learn whether the email button was approved.
app.get("/api/payment-authorizations/:authorizationId", requireFirebaseUser, async (req, res) => {
  try {
    const uid = req.firebaseUser.uid;
    const id = String(req.params.authorizationId || "");
    if (!/^[a-f0-9]{32}$/i.test(id)) {
      return res.status(400).json({ error: "Invalid authorization ID." });
    }

    const snap = await db.ref(`PaymentAuthorizations/${uid}/${id}`).get();
    if (!snap.exists()) return res.status(404).json({ error: "Authorization not found." });

    const record = snap.val();
    return res.json({
      authorizationId: id,
      status: record.status,
      transactionId: record.transactionId || null,
      amount: record.amount
    });
  } catch (error) {
    console.error("Status check error:", error);
    return res.status(500).json({ error: "Could not check authorization status." });
  }
});

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[ch]));
}

function simplePage(title, message) {
  return `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${escapeHtml(title)}</title></head><body style="font-family:Arial,sans-serif;max-width:520px;margin:40px auto;padding:20px">
  <h2>${escapeHtml(title)}</h2><p>${escapeHtml(message)}</p></body></html>`;
}

app.get("/", (_req, res) => res.send("Blood Management payment authorization backend is running. Demo only."));
app.listen(PORT, () => console.log(`Server listening on port ${PORT}`));
