// আগে Record পড়ো, যাতে Transaction আসল ডেটা পায়
const preSnap = await otpRef.get();

if (!preSnap.exists()) {
    return res.status(404).json({
        success: false,
        message: "OTP not found."
    });
}

const transactionResult = await otpRef.transaction(
    current => {

        // প্রথমবার null আসতে পারে: সেটি ফেরত দাও,
        // যাতে Firebase আসল ডেটা নিয়ে আবার callback চালায়
        if (current === null) {
            return current;
        }

        if (current.status === "COMPLETED") {
            return;
        }

        // ... বাকি কোড আগের মতোই থাকবে
