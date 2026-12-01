require("dotenv").config();

const express = require("express");
const admin = require("firebase-admin");
const crypto = require("crypto");

const app = express();

app.use(express.json({ limit: "10kb" }));

const PORT = process.env.PORT || 3000;

// ======================================
// CONFIGURATION
// ======================================

const OTP_EXPIRY = 5 * 60 * 1000; // 5 minutes
const OTP_COOLDOWN = 60 * 1000;   // 60 seconds
const MAX_ATTEMPTS = 5;

// ======================================
// ENVIRONMENT VARIABLES
// ======================================

function requiredEnv(name) {
    const value = process.env[name];

    if (!value) {
        throw new Error(`Missing environment variable: ${name}`);
    }

    return value;
}

const DATABASE_URL = requiredEnv("FIREBASE_DATABASE_URL");
const SERVICE_ACCOUNT_JSON = requiredEnv("FIREBASE_SERVICE_ACCOUNT_JSON");

const EMAILJS_SERVICE_ID = requiredEnv("EMAILJS_SERVICE_ID");
const EMAILJS_TEMPLATE_ID = requiredEnv("EMAILJS_TEMPLATE_ID");
const EMAILJS_PUBLIC_KEY = requiredEnv("EMAILJS_PUBLIC_KEY");
const EMAILJS_PRIVATE_KEY = requiredEnv("EMAILJS_PRIVATE_KEY");

// ======================================
// FIREBASE ADMIN INITIALIZATION
// ======================================

const serviceAccount = JSON.parse(SERVICE_ACCOUNT_JSON);

admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
    databaseURL: DATABASE_URL
});

const db = admin.database();

console.log("Firebase Admin initialized successfully.");

// ======================================
// HELPER FUNCTIONS
// ======================================

function makeId() {
    return crypto.randomBytes(16).toString("hex");
}

function generateOTP() {
    return crypto.randomInt(100000, 1000000).toString();
}

function hashOTP(uid, otp) {
    return crypto
        .createHash("sha256")
        .update(`${uid}:${otp}`)
        .digest("hex");
}

function safeCompare(a, b) {
    if (
        typeof a !== "string" ||
        typeof b !== "string" ||
        a.length !== b.length
    ) {
        return false;
    }

    return crypto.timingSafeEqual(
        Buffer.from(a, "hex"),
        Buffer.from(b, "hex")
    );
}

// ======================================
// FIREBASE AUTH MIDDLEWARE
// ======================================

async function requireFirebaseUser(req, res, next) {
    try {
        const authHeader = req.headers.authorization || "";

        if (!authHeader.startsWith("Bearer ")) {
            return res.status(401).json({
                success: false,
                message: "Authentication token is required."
            });
        }

        const token = authHeader.substring(7);

        const decodedToken = await admin.auth().verifyIdToken(token);

        req.user = decodedToken;

        next();

    } catch (error) {
        console.error("Authentication error:", error.message);

        return res.status(401).json({
            success: false,
            message: "Invalid or expired authentication token."
        });
    }
}

// ======================================
// EMAILJS OTP SENDER
// ======================================

async function sendEmailOTP(email, otp) {

    const response = await fetch(
        "https://api.emailjs.com/api/v1.0/email/send",
        {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({

                service_id: EMAILJS_SERVICE_ID,

                template_id: EMAILJS_TEMPLATE_ID,

                user_id: EMAILJS_PUBLIC_KEY,

                accessToken: EMAILJS_PRIVATE_KEY,

                template_params: {
                    email: email,
                    passcode: otp,
                    time: "5 minutes"
                }

            })
        }
    );

    const responseText = await response.text();

    if (!response.ok) {
        console.error("EmailJS error:", responseText);

        throw new Error("Failed to send OTP email.");
    }

    console.log("OTP email sent successfully.");
}

// ======================================
// SERVER STATUS
// ======================================

app.get("/", (req, res) => {

    res.status(200).send(
        "Blood Management OTP Backend is running. Demo payments only."
    );

});

// ======================================
// SEND OTP API
// ======================================

app.post(
    "/api/payment-otp/send",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.user.uid;
            const email = req.user.email;

            const { amount, method, senderComment } = req.body;

            // Email validation

            if (!email) {
                return res.status(400).json({
                    success: false,
                    message: "User email is not available."
                });
            }

            // Amount validation

            const paymentAmount = Number(amount);

            if (
                !Number.isFinite(paymentAmount) ||
                paymentAmount < 10 ||
                paymentAmount > 500000
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Enter a valid amount between 10 and 500000 BDT."
                });
            }

            // Payment method validation

            const allowedMethods = [
                "Card_DEMO",
                "bKash_DEMO",
                "Nagad_DEMO"
            ];

            if (!allowedMethods.includes(method)) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid payment method."
                });
            }

            // Comment validation

            const comment = String(senderComment || "").trim();

            if (comment.length > 500) {
                return res.status(400).json({
                    success: false,
                    message: "Message must be within 500 characters."
                });
            }

            // OTP cooldown

            const cooldownRef = db.ref(
                `PaymentOTPCooldowns/${uid}`
            );

            const cooldownSnap = await cooldownRef.get();

            const lastSentAt = Number(cooldownSnap.val() || 0);

            const now = Date.now();

            if (now - lastSentAt < OTP_COOLDOWN) {

                const remainingSeconds = Math.ceil(
                    (OTP_COOLDOWN - (now - lastSentAt)) / 1000
                );

                return res.status(429).json({
                    success: false,
                    message: `Please wait ${remainingSeconds} seconds before requesting another OTP.`
                });
            }

            // Generate OTP

            const otp = generateOTP();

            const otpId = makeId();

            const otpHash = hashOTP(uid, otp);

            const expiresAt = now + OTP_EXPIRY;

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            // Store OTP information

            await otpRef.set({

                userId: uid,

                userEmail: email,

                amount: paymentAmount,

                method: method,

                senderComment: comment,

                otpHash: otpHash,

                status: "PENDING",

                attempts: 0,

                createdAt: now,

                expiresAt: expiresAt

            });

            // Update cooldown

            await cooldownRef.set(now);

            // Send OTP email

            try {

                await sendEmailOTP(email, otp);

            } catch (emailError) {

                await otpRef.remove();

                await cooldownRef.remove();

                throw emailError;
            }

            return res.status(200).json({

                success: true,

                otpId: otpId,

                message: "OTP sent successfully to your email.",

                expiresIn: 300

            });

        } catch (error) {

            console.error("Send OTP error:", error);

            return res.status(500).json({

                success: false,

                message: "Unable to send OTP. Please try again."

            });

        }

    }
);

// ======================================
// VERIFY OTP API
// ======================================

app.post(
    "/api/payment-otp/verify",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.user.uid;

            const { otpId, otp } = req.body;

            // Validate OTP ID

            if (
                typeof otpId !== "string" ||
                !/^[a-f0-9]{32}$/i.test(otpId)
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid OTP request."
                });
            }

            // Validate OTP format

            if (
                typeof otp !== "string" ||
                !/^\d{6}$/.test(otp)
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Enter a valid 6-digit OTP."
                });
            }

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            // Get OTP record

            const otpSnap = await otpRef.get();

            if (!otpSnap.exists()) {

                return res.status(404).json({
                    success: false,
                    message: "OTP not found. Please request a new OTP."
                });

            }

            const otpRecord = otpSnap.val();

            // Check status

            if (otpRecord.status !== "PENDING") {

                return res.status(409).json({
                    success: false,
                    message: "OTP has already been used or is unavailable."
                });

            }

            // Check expiry

            if (Date.now() > Number(otpRecord.expiresAt)) {

                return res.status(410).json({
                    success: false,
                    message: "OTP expired. Please request a new OTP."
                });

            }

            // Check attempts

            if (
                Number(otpRecord.attempts || 0) >= MAX_ATTEMPTS
            ) {

                return res.status(429).json({
                    success: false,
                    message: "Too many attempts. Request a new OTP."
                });

            }

            // Compare OTP hash

            const submittedHash = hashOTP(uid, otp);

            const correct = safeCompare(
                submittedHash,
                otpRecord.otpHash
            );

            // Handle incorrect OTP

            if (!correct) {

                await otpRef.transaction(current => {

                    if (!current) return;

                    if (current.status !== "PENDING") return;

                    if (Date.now() > Number(current.expiresAt)) {
                        return;
                    }

                    current.attempts =
                        Number(current.attempts || 0) + 1;

                    return current;

                });

                return res.status(400).json({
                    success: false,
                    message: "Incorrect OTP. Please try again."
                });

            }

            // ======================================
            // CLAIM OTP ATOMICALLY
            // ======================================

            const claimResult = await otpRef.transaction(current => {

                if (!current) {
                    return;
                }

                if (current.status !== "PENDING") {
                    return;
                }

                if (Date.now() > Number(current.expiresAt)) {
                    return;
                }

                if (
                    Number(current.attempts || 0) >= MAX_ATTEMPTS
                ) {
                    return;
                }

                // Confirm the submitted OTP still matches

                if (current.otpHash !== submittedHash) {
                    return;
                }

                current.status = "PROCESSING";

                current.verifiedAt = Date.now();

                return current;

            });

            // Check transaction result

            if (!claimResult.committed) {

                const latestSnap = await otpRef.get();

                const latestRecord = latestSnap.val();

                let errorMessage = "OTP is no longer available.";

                if (!latestRecord) {

                    errorMessage =
                        "OTP not found. Request a new OTP.";

                } else if (latestRecord.status !== "PENDING") {

                    errorMessage =
                        "OTP has already been used or is unavailable.";

                } else if (
                    Date.now() > Number(latestRecord.expiresAt)
                ) {

                    errorMessage =
                        "OTP expired. Request a new OTP.";

                } else if (
                    Number(latestRecord.attempts || 0) >= MAX_ATTEMPTS
                ) {

                    errorMessage =
                        "Too many attempts. Request a new OTP.";

                }

                return res.status(409).json({

                    success: false,

                    message: errorMessage

                });

            }

            // Successfully claimed OTP

            const verifiedRecord = claimResult.snapshot.val();

            // ======================================
            // SAVE DEMO PAYMENT RECORD
            // ======================================

            const paymentId = makeId();

            const paymentRef = db.ref(
                `DemoPayments/${uid}/${paymentId}`
            );

            const paymentData = {

                paymentId: paymentId,

                userId: uid,

                userEmail: verifiedRecord.userEmail,

                amount: verifiedRecord.amount,

                method: verifiedRecord.method,

                senderComment: verifiedRecord.senderComment || "",

                status: "DEMO_VERIFIED",

                simulated: true,

                createdAt: Date.now()

            };

            try {

                await paymentRef.set(paymentData);

                // Mark OTP as completed

                await otpRef.update({

                    status: "COMPLETED",

                    completedAt: Date.now(),

                    otpHash: null

                });

            } catch (saveError) {

                console.error("Payment save error:", saveError);

                // Restore OTP status if payment saving fails

                await otpRef.transaction(current => {

                    if (
                        current &&
                        current.status === "PROCESSING"
                    ) {

                        current.status = "PENDING";

                        delete current.verifiedAt;

                        return current;

                    }

                    return;

                });

                return res.status(500).json({

                    success: false,

                    message: "Unable to save payment information."

                });

            }

            // ======================================
            // SUCCESS RESPONSE
            // ======================================

            return res.status(200).json({

                success: true,

                message: "OTP verified successfully.",

                paymentId: paymentId,

                amount: verifiedRecord.amount,

                method: verifiedRecord.method,

                status: "DEMO_VERIFIED"

            });

        } catch (error) {

            console.error("Verify OTP error:", error);

            return res.status(500).json({

                success: false,

                message: "OTP verification failed."

            });

        }

    }
);

// ======================================
// START SERVER
// ======================================

app.listen(PORT, () => {

    console.log(`Server running on port ${PORT}`);

});
