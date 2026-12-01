require("dotenv").config();

const express = require("express");
const admin = require("firebase-admin");
const crypto = require("crypto");

const app = express();

app.use(express.json({ limit: "10kb" }));

const PORT = process.env.PORT || 3000;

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

let serviceAccount;

try {
    serviceAccount = JSON.parse(
        requiredEnv("FIREBASE_SERVICE_ACCOUNT_JSON")
    );
} catch (error) {
    throw new Error("Invalid Firebase service account JSON.");
}

// ======================================
// FIREBASE INITIALIZATION
// ======================================

admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
    databaseURL: DATABASE_URL
});

const db = admin.database();

// ======================================
// EMAILJS CONFIGURATION
// ======================================

const EMAILJS_SERVICE_ID = requiredEnv("EMAILJS_SERVICE_ID");
const EMAILJS_TEMPLATE_ID = requiredEnv("EMAILJS_TEMPLATE_ID");
const EMAILJS_PUBLIC_KEY = requiredEnv("EMAILJS_PUBLIC_KEY");
const EMAILJS_PRIVATE_KEY = requiredEnv("EMAILJS_PRIVATE_KEY");

// ======================================
// OTP SETTINGS
// ======================================

const OTP_EXPIRY = 5 * 60 * 1000;
const OTP_COOLDOWN = 60 * 1000;
const MAX_ATTEMPTS = 5;

// ======================================
// HELPER FUNCTIONS
// ======================================

function makeId() {
    return crypto.randomUUID().replace(/-/g, "");
}

function generateOTP() {
    return crypto.randomInt(100000, 1000000).toString();
}

function hashOTP(otpId, otp) {
    return crypto
        .createHash("sha256")
        .update(`${otpId}:${otp}`)
        .digest("hex");
}

function safeCompareHash(hash1, hash2) {
    if (
        typeof hash1 !== "string" ||
        typeof hash2 !== "string" ||
        !/^[a-f0-9]{64}$/i.test(hash1) ||
        !/^[a-f0-9]{64}$/i.test(hash2)
    ) {
        return false;
    }

    return crypto.timingSafeEqual(
        Buffer.from(hash1, "hex"),
        Buffer.from(hash2, "hex")
    );
}

// ======================================
// FIREBASE AUTHENTICATION
// ======================================

async function requireFirebaseUser(req, res, next) {

    try {
        const header = req.headers.authorization || "";

        const match = header.match(/^Bearer (.+)$/i);

        if (!match) {
            return res.status(401).json({
                success: false,
                message: "Firebase login token required."
            });
        }

        const decoded = await admin.auth().verifyIdToken(match[1]);

        if (!decoded.uid || !decoded.email) {
            return res.status(401).json({
                success: false,
                message: "Verified account email required."
            });
        }

        req.firebaseUser = decoded;

        next();

    } catch (error) {

        console.error("Authentication error:", error.message);

        return res.status(401).json({
            success: false,
            message: "Invalid or expired login session."
        });
    }
}

// ======================================
// SEND EMAIL OTP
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

        throw new Error("EmailJS could not send OTP.");
    }

    return true;
}

// ======================================
// SEND PAYMENT OTP
// ======================================

app.post(
    "/api/payment-otp/send",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.firebaseUser.uid;
            const email = req.firebaseUser.email;

            const amount = Number(req.body.amount);

            const method = String(req.body.method || "");

            const senderComment = String(
                req.body.senderComment || ""
            ).trim();

            const allowedMethods = [
                "Card_DEMO",
                "bKash_DEMO",
                "Nagad_DEMO"
            ];

            if (
                !Number.isFinite(amount) ||
                amount < 10 ||
                amount > 500000
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Amount must be between 10 and 500000 BDT."
                });
            }

            if (!allowedMethods.includes(method)) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid payment method."
                });
            }

            if (senderComment.length > 500) {
                return res.status(400).json({
                    success: false,
                    message: "Message must be within 500 characters."
                });
            }

            // Rate limit

            const rateRef = db.ref(
                `PaymentOTPRateLimits/${uid}`
            );

            const rateSnap = await rateRef.get();

            if (rateSnap.exists()) {

                const lastSent = Number(
                    rateSnap.val().lastSentAt
                );

                if (
                    Date.now() - lastSent < OTP_COOLDOWN
                ) {
                    return res.status(429).json({
                        success: false,
                        message: "Please wait before requesting another OTP."
                    });
                }
            }

            await rateRef.set({
                lastSentAt: Date.now()
            });

            // Generate OTP

            const otpId = makeId();

            const otp = generateOTP();

            const otpHash = hashOTP(otpId, otp);

            const now = Date.now();

            const expiresAt = now + OTP_EXPIRY;

            const otpRecord = {

                otpId: otpId,

                userId: uid,

                userEmail: email,

                otpHash: otpHash,

                amount: amount,

                method: method,

                senderComment: senderComment,

                status: "PENDING",

                attempts: 0,

                createdAt: admin.database.ServerValue.TIMESTAMP,

                expiresAt: expiresAt
            };

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            await otpRef.set(otpRecord);

            // Send email

            try {

                await sendEmailOTP(email, otp);

            } catch (emailError) {

                await otpRef.remove();

                console.error(
                    "OTP email error:",
                    emailError.message
                );

                return res.status(502).json({
                    success: false,
                    message: "Could not send OTP email. Please check EmailJS settings."
                });
            }

            return res.json({

                success: true,

                otpId: otpId,

                message: "OTP sent successfully.",

                expiresIn: 300
            });

        } catch (error) {

            console.error("Send OTP error:", error);

            return res.status(500).json({
                success: false,
                message: "Could not process OTP request."
            });
        }
    }
);

// ======================================
// VERIFY PAYMENT OTP
// ======================================

app.post(
    "/api/payment-otp/verify",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.firebaseUser.uid;

            const otpId = String(req.body.otpId || "");

            const otp = String(req.body.otp || "");

            // Validate OTP ID

            if (!/^[a-f0-9]{32}$/i.test(otpId)) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid OTP request."
                });
            }

            // Validate OTP

            if (!/^\d{6}$/.test(otp)) {
                return res.status(400).json({
                    success: false,
                    message: "Enter a valid 6-digit OTP."
                });
            }

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            const otpSnap = await otpRef.get();

            if (!otpSnap.exists()) {
                return res.status(404).json({
                    success: false,
                    message: "OTP not found. Request a new OTP."
                });
            }

            const record = otpSnap.val();

            if (record.status !== "PENDING") {
                return res.status(409).json({
                    success: false,
                    message: "OTP has already been used or is unavailable."
                });
            }

            if (Date.now() > Number(record.expiresAt)) {

                await otpRef.update({
                    status: "EXPIRED"
                });

                return res.status(400).json({
                    success: false,
                    message: "OTP expired. Request a new OTP."
                });
            }

            if (
                Number(record.attempts || 0) >= MAX_ATTEMPTS
            ) {

                await otpRef.update({
                    status: "LOCKED"
                });

                return res.status(429).json({
                    success: false,
                    message: "Too many attempts. Request a new OTP."
                });
            }

            const submittedHash = hashOTP(otpId, otp);

            // ======================================
            // ATOMIC OTP CLAIM
            // ======================================

            const claimResult = await otpRef.transaction(
                current => {

                    if (!current) {
                        return;
                    }

                    if (current.status !== "PENDING") {
                        return;
                    }

                    if (
                        Date.now() > Number(current.expiresAt)
                    ) {
                        return;
                    }

                    if (
                        Number(current.attempts || 0) >= MAX_ATTEMPTS
                    ) {
                        return;
                    }

                    const isCorrect = safeCompareHash(
                        current.otpHash,
                        submittedHash
                    );

                    // Incorrect OTP

                    if (!isCorrect) {

                        current.attempts =
                            Number(current.attempts || 0) + 1;

                        if (current.attempts >= MAX_ATTEMPTS) {
                            current.status = "LOCKED";
                        }

                        return current;
                    }

                    // Correct OTP: claim it once

                    current.status = "PROCESSING";

                    current.verifiedAt = Date.now();

                    return current;
                },
                undefined,
                false
            );

            // ======================================
            // CHECK TRANSACTION RESULT
            // ======================================

            if (!claimResult.committed) {

                const latestSnap = await otpRef.get();

                const latestRecord = latestSnap.val();

                let errorMessage = "OTP is no longer available.";

                if (!latestRecord) {

                    errorMessage = "OTP not found. Request a new OTP.";

                } else if (latestRecord.status === "PROCESSING") {

                    errorMessage = "OTP verification is already processing.";

                } else if (latestRecord.status === "COMPLETED") {

                    errorMessage = "OTP has already been used.";

                } else if (latestRecord.status === "LOCKED") {

                    errorMessage = "Too many attempts. Request a new OTP.";

                } else if (latestRecord.status === "EXPIRED") {

                    errorMessage = "OTP expired. Request a new OTP.";

                } else if (
                    Date.now() > Number(latestRecord.expiresAt)
                ) {

                    await otpRef.update({
                        status: "EXPIRED"
                    });

                    errorMessage = "OTP expired. Request a new OTP.";
                }

                return res.status(409).json({
                    success: false,
                    message: errorMessage
                });
            }

            const verifiedRecord = claimResult.snapshot.val();

            // Wrong OTP: transaction committed an attempt update

            if (verifiedRecord.status === "PENDING") {

                return res.status(400).json({
                    success: false,
                    message: "Incorrect OTP."
                });
            }

            if (verifiedRecord.status !== "PROCESSING") {

                return res.status(409).json({
                    success: false,
                    message: "OTP is no longer available."
                });
            }

            // ======================================
            // SAVE DEMO PAYMENT
            // ======================================

            const transactionId =
                "DEMO-" +
                makeId().slice(0, 12).toUpperCase();

            const paymentId = otpId;

            const paymentRecord = {

                paymentId: paymentId,

                transactionId: transactionId,

                userId: uid,

                userEmail: verifiedRecord.userEmail,

                amount: verifiedRecord.amount,

                method: verifiedRecord.method,

                status: "SIMULATED_SUCCESS",

                demo: true,

                paymentType: "SIMULATED",

                createdAt: admin.database.ServerValue.TIMESTAMP
            };

            if (verifiedRecord.senderComment) {
                paymentRecord.senderComment =
                    verifiedRecord.senderComment;
            }

            await db.ref(
                `DemoPayments/${uid}/${paymentId}`
            ).set(paymentRecord);

            // Mark OTP as completed

            await otpRef.update({

                status: "COMPLETED",

                transactionId: transactionId,

                completedAt: admin.database.ServerValue.TIMESTAMP,

                otpHash: null
            });

            return res.json({

                success: true,

                message: "OTP verified. Demo payment saved successfully.",

                paymentId: paymentId,

                transactionId: transactionId,

                status: "SIMULATED_SUCCESS",

                demo: true
            });

        } catch (error) {

            console.error(
                "OTP verification error:",
                error
            );

            return res.status(500).json({
                success: false,
                message: "Could not verify OTP or save payment."
            });
        }
    }
);

// ======================================
// SERVER STATUS
// ======================================

app.get("/", (req, res) => {

    res.send(
        "Blood Management OTP Backend is running. Demo payments only."
    );

});

// ======================================
// START SERVER
// ======================================

app.listen(PORT, () => {

    console.log(
        `Server running on port ${PORT}`
    );

});
