// Claim OTP atomically to prevent reuse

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

    if (Number(current.attempts || 0) >= MAX_ATTEMPTS) {
        return;
    }

    current.status = "PROCESSING";
    current.verifiedAt = Date.now();

    return current;
});

if (!claimResult.committed) {

    const latestSnap = await otpRef.get();

    const latestRecord = latestSnap.val();

    let errorMessage = "OTP is no longer available.";

    if (!latestRecord) {
        errorMessage = "OTP not found. Request a new OTP.";
    } else if (latestRecord.status !== "PENDING") {
        errorMessage = "OTP has already been used or is unavailable.";
    } else if (Date.now() > Number(latestRecord.expiresAt)) {
        errorMessage = "OTP expired. Request a new OTP.";
    } else if (Number(latestRecord.attempts || 0) >= MAX_ATTEMPTS) {
        errorMessage = "Too many attempts. Request a new OTP.";
    }

    return res.status(409).json({
        success: false,
        message: errorMessage
    });
}

// Use the successfully claimed record
const verifiedRecord = claimResult.snapshot.val();
