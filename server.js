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

const serviceAccount = JSON.parse(
    requiredEnv("FIREBASE_SERVICE_ACCOUNT_JSON")
);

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
// HELPERS
// ======================================

function makeId() {
    return crypto.randomUUID().replace(/-/g, "");
}

function generateOTP() {
    return crypto.randomInt(100000, 1000000).toString();
}

// Same hashing method for generation and verification.
function hashOTP(otpId, otp) {
    return crypto
        .createHash("sha256")
        .update(`${otpId}:${otp}`, "utf8")
        .digest("hex");
}

// Constant-time hash comparison.
function safeCompareHash(a, b) {

    if (
        typeof a !== "string" ||
        typeof b !== "string" ||
        !/^[a-f0-9]{64}$/i.test(a) ||
        !/^[a-f0-9]{64}$/i.test(b)
    ) {
        return false;
    }

    const hashA = Buffer.from(a, "hex");
    const hashB = Buffer.from(b, "hex");

    return crypto.timingSafeEqual(hashA, hashB);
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
                message: "Login required."
            });
        }

        const decoded = await admin.auth().verifyIdToken(match[1]);

        if (
            !decoded.uid ||
            !decoded.email ||
            !decoded.email_verified
        ) {

            return res.status(401).json({
                success: false,
                message: "Verified email account required."
            });
        }

        req.firebaseUser = decoded;

        next();

    } catch (error) {

        console.error(
            "Authentication error:",
            error.message
        );

        return res.status(401).json({
            success: false,
            message: "Invalid or expired session."
        });
    }
}

// ======================================
// EMAIL OTP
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
                    email,
                    passcode: otp,
                    time: "5 minutes"
                }
            })
        }
    );

    if (!response.ok) {

        const errorText = await response.text();

        console.error("EmailJS error:", errorText);

        throw new Error("EmailJS failed.");
    }
}

// ======================================
// RATE LIMIT
// ======================================

async function checkRateLimit(uid) {

    const ref = db.ref(`PaymentOTPRateLimits/${uid}`);

    const now = Date.now();

    const result = await ref.transaction(current => {

        if (
            current &&
            now - Number(current.lastSentAt || 0) < OTP_COOLDOWN
        ) {
            return;
        }

        return {
            lastSentAt: now
        };

    });

    return result.committed;
}

// ======================================
// SEND OTP
// ======================================

app.post(
    "/api/payment-otp/send",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.firebaseUser.uid;

            const email = req.firebaseUser.email;

            const amount = Number(req.body.amount);

            const method = String(req.body.method || "").trim();

            const senderComment = String(
                req.body.senderComment || ""
            ).trim();

            const methods = [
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
                    message: "Invalid payment amount."
                });
            }

            if (!methods.includes(method)) {

                return res.status(400).json({
                    success: false,
                    message: "Invalid payment method."
                });
            }

            if (senderComment.length > 500) {

                return res.status(400).json({
                    success: false,
                    message: "Comment too long."
                });
            }

            const allowed = await checkRateLimit(uid);

            if (!allowed) {

                return res.status(429).json({
                    success: false,
                    message: "Wait 60 seconds before requesting another OTP."
                });
            }

            const otpId = makeId();

            const otp = generateOTP();

            const now = Date.now();

            const otpHash = hashOTP(otpId, otp);

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            await otpRef.set({

                otpId,

                userId: uid,

                userEmail: email,

                otpHash,

                amount,

                method,

                senderComment,

                status: "PENDING",

                attempts: 0,

                createdAt: now,

                expiresAt: now + OTP_EXPIRY

            });

            console.log("OTP CREATED:", {
                uid,
                otpId,
                hashLength: otpHash.length,
                status: "PENDING"
            });

            try {

                await sendEmailOTP(email, otp);

            } catch (error) {

                await otpRef.remove();

                return res.status(502).json({
                    success: false,
                    message: "Could not send OTP email."
                });
            }

            return res.json({

                success: true,

                otpId,

                message: "OTP sent successfully.",

                expiresIn: 300

            });

        } catch (error) {

            console.error("Send OTP error:", error);

            return res.status(500).json({
                success: false,
                message: "Could not send OTP."
            });
        }
    }
);

// ======================================
// VERIFY OTP + CREATE DEMO PAYMENT
// ======================================

app.post(
    "/api/payment-otp/verify",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.firebaseUser.uid;

            const otpId = String(
                req.body.otpId || ""
            ).trim();

            const otp = String(
                req.body.otp || ""
            ).trim();

            // ----------------------------------
            // INPUT VALIDATION
            // ----------------------------------

            if (!/^[a-f0-9]{32}$/i.test(otpId)) {

                return res.status(400).json({
                    success: false,
                    message: "Invalid OTP request."
                });
            }

            if (!/^\d{6}$/.test(otp)) {

                return res.status(400).json({
                    success: false,
                    message: "Enter a valid 6-digit OTP."
                });
            }

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            const submittedHash = hashOTP(otpId, otp);

            // ----------------------------------
            // SAFE DEBUG INFORMATION
            // ----------------------------------

            console.log("========== OTP VERIFY START ==========");

            console.log({
                uid,
                otpId,
                otpLength: otp.length,
                submittedHashLength: submittedHash.length
            });

            // ----------------------------------
            // STEP 1: CLAIM OTP TRANSACTION
            // ----------------------------------

            const proposedTransactionId =
                "DEMO-" +
                makeId().slice(0, 12).toUpperCase();

            const transactionResult = await otpRef.transaction(

                current => {

                    if (!current) {
                        return;
                    }

                    if (current.status === "COMPLETED") {
                        return;
                    }

                    // EXPIRED
                    if (current.status === "PENDING") {

                        if (
                            Date.now() >= Number(current.expiresAt)
                        ) {

                            current.status = "EXPIRED";

                            return current;
                        }

                        // MAX ATTEMPTS
                        if (
                            Number(current.attempts || 0) >= MAX_ATTEMPTS
                        ) {

                            current.status = "LOCKED";

                            return current;
                        }

                        // HASH COMPARISON
                        const hashMatches = safeCompareHash(
                            current.otpHash,
                            submittedHash
                        );

                        console.log("OTP HASH CHECK:", {

                            recordExists: true,

                            storedHashExists: !!current.otpHash,

                            storedHashLength:
                                current.otpHash
                                    ? current.otpHash.length
                                    : 0,

                            submittedHashLength:
                                submittedHash.length,

                            hashMatches,

                            status: current.status,

                            attempts: current.attempts

                        });

                        // INCORRECT OTP
                        if (!hashMatches) {

                            current.attempts =
                                Number(current.attempts || 0) + 1;

                            if (current.attempts >= MAX_ATTEMPTS) {

                                current.status = "LOCKED";
                            }

                            return current;
                        }

                        // CORRECT OTP
                        current.status = "PROCESSING";

                        current.verifiedAt = Date.now();

                        current.transactionId =
                            current.transactionId ||
                            proposedTransactionId;

                        return current;
                    }

                    // RESUME PROCESSING
                    if (current.status === "PROCESSING") {

                        const hashMatches = safeCompareHash(
                            current.otpHash,
                            submittedHash
                        );

                        console.log("OTP RESUME CHECK:", {

                            recordExists: true,

                            hashExists: !!current.otpHash,

                            hashMatches,

                            status: current.status

                        });

                        if (!hashMatches) {
                            return;
                        }

                        current.transactionId =
                            current.transactionId ||
                            proposedTransactionId;

                        return current;
                    }

                    return;

                },

                undefined,

                false
            );

            // ----------------------------------
            // STEP 2: READ LATEST RECORD
            // ----------------------------------

            const snap = await otpRef.get();

            const record = snap.val();

            console.log("OTP TRANSACTION RESULT:", {
                committed: transactionResult.committed,
                recordExists: !!record,
                status: record?.status,
                attempts: record?.attempts
            });

            if (!record) {

                return res.status(404).json({
                    success: false,
                    message: "OTP not found."
                });
            }

            // ----------------------------------
            // CHECK EXPIRED
            // ----------------------------------

            if (record.status === "EXPIRED") {

                return res.status(400).json({
                    success: false,
                    message: "OTP expired. Request a new OTP."
                });
            }

            // ----------------------------------
            // CHECK LOCKED
            // ----------------------------------

            if (record.status === "LOCKED") {

                return res.status(429).json({
                    success: false,
                    message: "OTP locked. Request a new OTP."
                });
            }

            // ----------------------------------
            // CHECK COMPLETED
            // ----------------------------------

            if (record.status === "COMPLETED") {

                return res.status(409).json({
                    success: false,
                    message: "Payment already completed.",
                    paymentId: otpId,
                    transactionId: record.transactionId
                });
            }

            // ----------------------------------
            // CHECK INCORRECT OTP
            // ----------------------------------

            if (record.status === "PENDING") {

                return res.status(400).json({

                    success: false,

                    message: "Incorrect OTP.",

                    attemptsRemaining: Math.max(
                        0,
                        MAX_ATTEMPTS -
                        Number(record.attempts || 0)
                    )

                });
            }

            // ----------------------------------
            // CHECK PROCESSING STATUS
            // ----------------------------------

            if (record.status !== "PROCESSING") {

                return res.status(409).json({
                    success: false,
                    message: "OTP verification conflict."
                });
            }

            // ----------------------------------
            // VERIFY HASH BEFORE PAYMENT
            // ----------------------------------

            const finalHashMatches = safeCompareHash(
                record.otpHash,
                submittedHash
            );

            console.log("FINAL OTP HASH CHECK:", {
                recordExists: true,
                storedHashExists: !!record.otpHash,
                finalHashMatches
            });

            if (!finalHashMatches) {

                return res.status(409).json({
                    success: false,
                    message: "OTP verification conflict."
                });
            }

            // ----------------------------------
            // STEP 3: CREATE PAYMENT
            // ----------------------------------

            const paymentId = otpId;

            const transactionId = record.transactionId;

            if (!transactionId) {

                throw new Error("Missing transaction ID.");
            }

            const paymentRef = db.ref(
                `DemoPayments/${uid}/${paymentId}`
            );

            const paymentRecord = {

                paymentId,

                transactionId,

                userId: uid,

                userEmail: record.userEmail,

                amount: record.amount,

                method: record.method,

                status: "SIMULATED_SUCCESS",

                demo: true,

                paymentType: "SIMULATED",

                createdAt: record.verifiedAt || Date.now()

            };

            if (record.senderComment) {

                paymentRecord.senderComment =
                    record.senderComment;
            }

            await paymentRef.transaction(

                current => {

                    if (current) {
                        return;
                    }

                    return paymentRecord;

                },

                undefined,

                false
            );

            // ----------------------------------
            // VERIFY PAYMENT RECORD
            // ----------------------------------

            const paymentSnap = await paymentRef.get();

            const existingPayment = paymentSnap.val();

            if (!existingPayment) {

                throw new Error(
                    "Payment record was not saved."
                );
            }

            if (

                existingPayment.paymentId !== paymentId ||

                existingPayment.transactionId !== transactionId ||

                existingPayment.userId !== uid

            ) {

                return res.status(409).json({
                    success: false,
                    message: "Payment record conflict."
                });
            }

            // ----------------------------------
            // STEP 4: COMPLETE OTP
            // ----------------------------------

            await otpRef.update({

                status: "COMPLETED",

                transactionId,

                completedAt: Date.now(),

                otpHash: null

            });

            console.log("PAYMENT COMPLETED:", {
                uid,
                paymentId,
                transactionId,
                status: "SIMULATED_SUCCESS"
            });

            // ----------------------------------
            // STEP 5: SUCCESS RESPONSE
            // ----------------------------------

            return res.json({

                success: true,

                message: "Payment Successful!",

                paymentId,

                transactionId,

                amount: record.amount,

                method: record.method,

                status: "SIMULATED_SUCCESS",

                demo: true

            });

        } catch (error) {

            console.error(
                "Verification error:",
                error
            );

            return res.status(500).json({

                success: false,

                message:
                    "Could not verify OTP or save payment."

            });
        }
    }
);

// ======================================
// SERVER STATUS
// ======================================

app.get("/", (req, res) => {

    res.send(
        "Blood Management OTP Backend is running."
    );

});

// ======================================
// START SERVER
// ======================================

app.listen(PORT, () => {

    console.log(
        `Server running on port ${PORT}`
    );

});require("dotenv").config();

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

const serviceAccount = JSON.parse(
    requiredEnv("FIREBASE_SERVICE_ACCOUNT_JSON")
);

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
// HELPERS
// ======================================

function makeId() {
    return crypto.randomUUID().replace(/-/g, "");
}

function generateOTP() {
    return crypto.randomInt(100000, 1000000).toString();
}

// Same hashing method for generation and verification.
function hashOTP(otpId, otp) {
    return crypto
        .createHash("sha256")
        .update(`${otpId}:${otp}`, "utf8")
        .digest("hex");
}

// Constant-time hash comparison.
function safeCompareHash(a, b) {

    if (
        typeof a !== "string" ||
        typeof b !== "string" ||
        !/^[a-f0-9]{64}$/i.test(a) ||
        !/^[a-f0-9]{64}$/i.test(b)
    ) {
        return false;
    }

    const hashA = Buffer.from(a, "hex");
    const hashB = Buffer.from(b, "hex");

    return crypto.timingSafeEqual(hashA, hashB);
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
                message: "Login required."
            });
        }

        const decoded = await admin.auth().verifyIdToken(match[1]);

        if (
            !decoded.uid ||
            !decoded.email ||
            !decoded.email_verified
        ) {

            return res.status(401).json({
                success: false,
                message: "Verified email account required."
            });
        }

        req.firebaseUser = decoded;

        next();

    } catch (error) {

        console.error(
            "Authentication error:",
            error.message
        );

        return res.status(401).json({
            success: false,
            message: "Invalid or expired session."
        });
    }
}

// ======================================
// EMAIL OTP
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
                    email,
                    passcode: otp,
                    time: "5 minutes"
                }
            })
        }
    );

    if (!response.ok) {

        const errorText = await response.text();

        console.error("EmailJS error:", errorText);

        throw new Error("EmailJS failed.");
    }
}

// ======================================
// RATE LIMIT
// ======================================

async function checkRateLimit(uid) {

    const ref = db.ref(`PaymentOTPRateLimits/${uid}`);

    const now = Date.now();

    const result = await ref.transaction(current => {

        if (
            current &&
            now - Number(current.lastSentAt || 0) < OTP_COOLDOWN
        ) {
            return;
        }

        return {
            lastSentAt: now
        };

    });

    return result.committed;
}

// ======================================
// SEND OTP
// ======================================

app.post(
    "/api/payment-otp/send",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.firebaseUser.uid;

            const email = req.firebaseUser.email;

            const amount = Number(req.body.amount);

            const method = String(req.body.method || "").trim();

            const senderComment = String(
                req.body.senderComment || ""
            ).trim();

            const methods = [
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
                    message: "Invalid payment amount."
                });
            }

            if (!methods.includes(method)) {

                return res.status(400).json({
                    success: false,
                    message: "Invalid payment method."
                });
            }

            if (senderComment.length > 500) {

                return res.status(400).json({
                    success: false,
                    message: "Comment too long."
                });
            }

            const allowed = await checkRateLimit(uid);

            if (!allowed) {

                return res.status(429).json({
                    success: false,
                    message: "Wait 60 seconds before requesting another OTP."
                });
            }

            const otpId = makeId();

            const otp = generateOTP();

            const now = Date.now();

            const otpHash = hashOTP(otpId, otp);

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            await otpRef.set({

                otpId,

                userId: uid,

                userEmail: email,

                otpHash,

                amount,

                method,

                senderComment,

                status: "PENDING",

                attempts: 0,

                createdAt: now,

                expiresAt: now + OTP_EXPIRY

            });

            console.log("OTP CREATED:", {
                uid,
                otpId,
                hashLength: otpHash.length,
                status: "PENDING"
            });

            try {

                await sendEmailOTP(email, otp);

            } catch (error) {

                await otpRef.remove();

                return res.status(502).json({
                    success: false,
                    message: "Could not send OTP email."
                });
            }

            return res.json({

                success: true,

                otpId,

                message: "OTP sent successfully.",

                expiresIn: 300

            });

        } catch (error) {

            console.error("Send OTP error:", error);

            return res.status(500).json({
                success: false,
                message: "Could not send OTP."
            });
        }
    }
);

// ======================================
// VERIFY OTP + CREATE DEMO PAYMENT
// ======================================

app.post(
    "/api/payment-otp/verify",
    requireFirebaseUser,
    async (req, res) => {

        try {

            const uid = req.firebaseUser.uid;

            const otpId = String(
                req.body.otpId || ""
            ).trim();

            const otp = String(
                req.body.otp || ""
            ).trim();

            // ----------------------------------
            // INPUT VALIDATION
            // ----------------------------------

            if (!/^[a-f0-9]{32}$/i.test(otpId)) {

                return res.status(400).json({
                    success: false,
                    message: "Invalid OTP request."
                });
            }

            if (!/^\d{6}$/.test(otp)) {

                return res.status(400).json({
                    success: false,
                    message: "Enter a valid 6-digit OTP."
                });
            }

            const otpRef = db.ref(
                `PaymentOTPs/${uid}/${otpId}`
            );

            const submittedHash = hashOTP(otpId, otp);

            // ----------------------------------
            // SAFE DEBUG INFORMATION
            // ----------------------------------

            console.log("========== OTP VERIFY START ==========");

            console.log({
                uid,
                otpId,
                otpLength: otp.length,
                submittedHashLength: submittedHash.length
            });

            // ----------------------------------
            // STEP 1: CLAIM OTP TRANSACTION
            // ----------------------------------

            const proposedTransactionId =
                "DEMO-" +
                makeId().slice(0, 12).toUpperCase();

            const transactionResult = await otpRef.transaction(

                current => {

                    if (!current) {
                        return;
                    }

                    if (current.status === "COMPLETED") {
                        return;
                    }

                    // EXPIRED
                    if (current.status === "PENDING") {

                        if (
                            Date.now() >= Number(current.expiresAt)
                        ) {

                            current.status = "EXPIRED";

                            return current;
                        }

                        // MAX ATTEMPTS
                        if (
                            Number(current.attempts || 0) >= MAX_ATTEMPTS
                        ) {

                            current.status = "LOCKED";

                            return current;
                        }

                        // HASH COMPARISON
                        const hashMatches = safeCompareHash(
                            current.otpHash,
                            submittedHash
                        );

                        console.log("OTP HASH CHECK:", {

                            recordExists: true,

                            storedHashExists: !!current.otpHash,

                            storedHashLength:
                                current.otpHash
                                    ? current.otpHash.length
                                    : 0,

                            submittedHashLength:
                                submittedHash.length,

                            hashMatches,

                            status: current.status,

                            attempts: current.attempts

                        });

                        // INCORRECT OTP
                        if (!hashMatches) {

                            current.attempts =
                                Number(current.attempts || 0) + 1;

                            if (current.attempts >= MAX_ATTEMPTS) {

                                current.status = "LOCKED";
                            }

                            return current;
                        }

                        // CORRECT OTP
                        current.status = "PROCESSING";

                        current.verifiedAt = Date.now();

                        current.transactionId =
                            current.transactionId ||
                            proposedTransactionId;

                        return current;
                    }

                    // RESUME PROCESSING
                    if (current.status === "PROCESSING") {

                        const hashMatches = safeCompareHash(
                            current.otpHash,
                            submittedHash
                        );

                        console.log("OTP RESUME CHECK:", {

                            recordExists: true,

                            hashExists: !!current.otpHash,

                            hashMatches,

                            status: current.status

                        });

                        if (!hashMatches) {
                            return;
                        }

                        current.transactionId =
                            current.transactionId ||
                            proposedTransactionId;

                        return current;
                    }

                    return;

                },

                undefined,

                false
            );

            // ----------------------------------
            // STEP 2: READ LATEST RECORD
            // ----------------------------------

            const snap = await otpRef.get();

            const record = snap.val();

            console.log("OTP TRANSACTION RESULT:", {
                committed: transactionResult.committed,
                recordExists: !!record,
                status: record?.status,
                attempts: record?.attempts
            });

            if (!record) {

                return res.status(404).json({
                    success: false,
                    message: "OTP not found."
                });
            }

            // ----------------------------------
            // CHECK EXPIRED
            // ----------------------------------

            if (record.status === "EXPIRED") {

                return res.status(400).json({
                    success: false,
                    message: "OTP expired. Request a new OTP."
                });
            }

            // ----------------------------------
            // CHECK LOCKED
            // ----------------------------------

            if (record.status === "LOCKED") {

                return res.status(429).json({
                    success: false,
                    message: "OTP locked. Request a new OTP."
                });
            }

            // ----------------------------------
            // CHECK COMPLETED
            // ----------------------------------

            if (record.status === "COMPLETED") {

                return res.status(409).json({
                    success: false,
                    message: "Payment already completed.",
                    paymentId: otpId,
                    transactionId: record.transactionId
                });
            }

            // ----------------------------------
            // CHECK INCORRECT OTP
            // ----------------------------------

            if (record.status === "PENDING") {

                return res.status(400).json({

                    success: false,

                    message: "Incorrect OTP.",

                    attemptsRemaining: Math.max(
                        0,
                        MAX_ATTEMPTS -
                        Number(record.attempts || 0)
                    )

                });
            }

            // ----------------------------------
            // CHECK PROCESSING STATUS
            // ----------------------------------

            if (record.status !== "PROCESSING") {

                return res.status(409).json({
                    success: false,
                    message: "OTP verification conflict."
                });
            }

            // ----------------------------------
            // VERIFY HASH BEFORE PAYMENT
            // ----------------------------------

            const finalHashMatches = safeCompareHash(
                record.otpHash,
                submittedHash
            );

            console.log("FINAL OTP HASH CHECK:", {
                recordExists: true,
                storedHashExists: !!record.otpHash,
                finalHashMatches
            });

            if (!finalHashMatches) {

                return res.status(409).json({
                    success: false,
                    message: "OTP verification conflict."
                });
            }

            // ----------------------------------
            // STEP 3: CREATE PAYMENT
            // ----------------------------------

            const paymentId = otpId;

            const transactionId = record.transactionId;

            if (!transactionId) {

                throw new Error("Missing transaction ID.");
            }

            const paymentRef = db.ref(
                `DemoPayments/${uid}/${paymentId}`
            );

            const paymentRecord = {

                paymentId,

                transactionId,

                userId: uid,

                userEmail: record.userEmail,

                amount: record.amount,

                method: record.method,

                status: "SIMULATED_SUCCESS",

                demo: true,

                paymentType: "SIMULATED",

                createdAt: record.verifiedAt || Date.now()

            };

            if (record.senderComment) {

                paymentRecord.senderComment =
                    record.senderComment;
            }

            await paymentRef.transaction(

                current => {

                    if (current) {
                        return;
                    }

                    return paymentRecord;

                },

                undefined,

                false
            );

            // ----------------------------------
            // VERIFY PAYMENT RECORD
            // ----------------------------------

            const paymentSnap = await paymentRef.get();

            const existingPayment = paymentSnap.val();

            if (!existingPayment) {

                throw new Error(
                    "Payment record was not saved."
                );
            }

            if (

                existingPayment.paymentId !== paymentId ||

                existingPayment.transactionId !== transactionId ||

                existingPayment.userId !== uid

            ) {

                return res.status(409).json({
                    success: false,
                    message: "Payment record conflict."
                });
            }

            // ----------------------------------
            // STEP 4: COMPLETE OTP
            // ----------------------------------

            await otpRef.update({

                status: "COMPLETED",

                transactionId,

                completedAt: Date.now(),

                otpHash: null

            });

            console.log("PAYMENT COMPLETED:", {
                uid,
                paymentId,
                transactionId,
                status: "SIMULATED_SUCCESS"
            });

            // ----------------------------------
            // STEP 5: SUCCESS RESPONSE
            // ----------------------------------

            return res.json({

                success: true,

                message: "Payment Successful!",

                paymentId,

                transactionId,

                amount: record.amount,

                method: record.method,

                status: "SIMULATED_SUCCESS",

                demo: true

            });

        } catch (error) {

            console.error(
                "Verification error:",
                error
            );

            return res.status(500).json({

                success: false,

                message:
                    "Could not verify OTP or save payment."

            });
        }
    }
);

// ======================================
// SERVER STATUS
// ======================================

app.get("/", (req, res) => {

    res.send(
        "Blood Management OTP Backend is running."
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
