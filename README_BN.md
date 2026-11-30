# Payment Email Authorization Backend (DEMO only)

এটি আসল bKash payment gateway নয়। কোনো টাকা পাঠায়/গ্রহণ করে না। Sender-এর registered Firebase email-এ authorization email পাঠায়। Email-এর Review Authorization লিংক খুলে ব্যবহারকারীকে আবার APPROVE AUTHORIZATION বোতাম চাপতে হয়। তারপর backend `DemoPayments`-এ `SIMULATED_SUCCESS` লেখে।

## 1. দরকারি জিনিস
- Node.js 20+
- Firebase project `bloodmanagement-e8b17`
- Firebase Admin SDK service-account JSON
- Gmail SMTP App Password (Gmail account-এ 2-Step Verification চালু থাকতে হয়)
- Node.js host (যেমন Render বা অন্য trusted HTTPS host)

কোনো Gmail password, app password, Firebase private key বা service-account JSON কারও সঙ্গে শেয়ার করবে না; GitHub-এ commit করবে না।

## 2. লোকালি চালানো
```bash
npm install
```
`.env.example` কপি করে `.env` বানাও এবং values বসাও। তারপর:
```bash
npm start
```
লোকাল testing-এর জন্য BASE_URL-এ HTTPS public tunnel বা deployed HTTPS URL লাগবে; শুধু localhost email link ফোনে কাজ করবে না।

## 3. Firebase service account
Firebase Console → Project settings → Service accounts → Generate new private key.
JSON-টি private রাখবে। Hosting provider-এর Environment Variables-এ `FIREBASE_SERVICE_ACCOUNT_JSON` নামে পুরো JSON এক লাইনে রাখবে।

## 4. Gmail SMTP
Google Account-এ 2-Step Verification চালু করে App Password তৈরি করো। `SMTP_USER`-এ Gmail address এবং `SMTP_APP_PASSWORD`-এ App Password দাও। Gmail-এর normal login password ব্যবহার করবে না।

## 5. Hosting environment variables
- `BASE_URL`: deployed backend-এর HTTPS base URL, শেষে slash নয়
- `FIREBASE_DATABASE_URL`: project RTDB URL
- `FIREBASE_SERVICE_ACCOUNT_JSON`: service-account JSON
- `SMTP_USER`: sender Gmail
- `SMTP_APP_PASSWORD`: Gmail App Password

Deploy command: `npm install`
Start command: `npm start`

Deploy হওয়ার পর `https://YOUR-HOST/` খুলে running message দেখো।

## 6. Database Rules
বর্তমান Rules-এর শুধু `DemoPayments` section বদলে নিচেরটা বসাও এবং নতুন `PaymentAuthorizations` section যোগ করো। Admin SDK rules bypass করে; Android client write করতে পারবে না।

```json
"DemoPayments": {
  "$uid": {
    ".read": "auth != null && auth.uid == $uid",
    ".write": false
  }
},
"PaymentAuthorizations": {
  "$uid": {
    ".read": "auth != null && auth.uid == $uid",
    ".write": false
  }
}
```

`AuthorizationTokens` node-এ client read/write কোনো অনুমতি দিও না; root-এর `.read:false` এবং `.write:false` সেটাই নিশ্চিত করবে।

## 7. Android app integration
Android app থেকে Firebase ID token নিয়ে:
- POST `/api/payment-authorizations` পাঠাবে: JSON `{ "amount": 100, "senderComment": "..." }`
- Header: `Authorization: Bearer <Firebase ID token>`
- response-এর `authorizationId` সংরক্ষণ করবে।
- প্রতি কয়েক সেকেন্ডে GET `/api/payment-authorizations/{authorizationId}` কল করবে একই Authorization header দিয়ে।
- status `APPROVED` হলে DemoPayments record পড়বে এবং UI-তে `SIMULATED SUCCESS` দেখাবে।
- `PENDING` থাকলে “Email sent. Please approve from your email.” দেখাবে।
- `EMAIL_FAILED` বা backend error হলে success দেখাবে না।

## Important
- এই sample demo/testing workflow-এর জন্য। Production payment-এর জন্য licensed payment gateway, server-side verification, abuse protection, rate limits, audit logs এবং security review লাগবে।
- Email provider-এর link scanners GET request করতে পারে; তাই GET `/approve` শুধু confirmation page দেখায়। Actual approval কেবল POST button click-এ হয়।
- Service-account key এবং SMTP app password secret হিসেবে রাখবে।
