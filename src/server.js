require("dotenv").config();

const express = require("express");
const {
  CShield,
  DefaultRequestVerifier,
  DefaultResponseSigner,
  DefaultPrivateKeyProvider,
  CShieldEnvironment,
  captureRawBody,
} = require("nodejs-c-shield-sdk");

const app = express();
// verify: captureRawBody BẮT BUỘC — SDK hash RAW BYTES của body trên dây (không phải
// JSON.stringify(req.body) dựng lại). Thiếu dòng này mọi route JSON verify sẽ 500
// CSHIELD_MISCONFIGURED.
app.use(express.json({ verify: captureRawBody }));

/* =====================================================
   1. Private key KÝ RESPONSE (base64-encoded PEM)
   Encode: base64 -w 0 private.pem  (decode tự động tại runtime)

   KHÔNG cần public key: verify REQUEST dùng chữ ký THIẾT BỊ (ECDSA P-256, hardware-backed).
   Public key thiết bị + trustLevel rút từ access token ES256 trong header cs-proof, verify
   OFFLINE qua JWKS của realm (khai ở §2). SDK chạy THUẦN ES256 — không fallback.
===================================================== */
if (!process.env.CSHIELD_PRIVATE_KEY) {
  console.error("Missing env var: CSHIELD_PRIVATE_KEY");
  process.exit(1);
}

const privateKey = Buffer.from(
  process.env.CSHIELD_PRIVATE_KEY,
  "base64",
).toString("utf8");

const privateKeyProvider = new DefaultPrivateKeyProvider(privateKey);

/* =====================================================
   2. Khởi tạo CShield
   realm = định danh CHÍNH server này (customerCode:applicationId:environment) — BẮT BUỘC, server
   tự pin, KHÔNG lấy từ token client. Dùng để verify access token ES256 offline qua JWKS + bắt
   aud == tenant:<realm>. customerCode/applicationId truyền NGUYÊN như trong license (app sample
   embedded: CMCCS / cshield-embedded-sample); environment từ CSHIELD_ENVIRONMENT (mặc định DEV). SDK
   tự hạ chữ thường.

   => realm hiệu dụng: cmccs:cshield-embedded-sample:<env>  (vd :dev)
      aud kỳ vọng:    tenant:cmccs:cshield-embedded-sample:<env>
===================================================== */

// environment đọc từ env CSHIELD_ENVIRONMENT (DEV/STAGING/PROD, không phân biệt hoa/thường). Không
// set hoặc giá trị lạ → mặc định DEV. Đặt PROD để test realm prod (PHẢI khớp env inject phía client
// + policy apple_environment=production bên BE cho realm đó).
const resolveEnvironment = () => {
  const raw = (process.env.CSHIELD_ENVIRONMENT || "").trim().toUpperCase();
  return Object.values(CShieldEnvironment).includes(raw) ? raw : CShieldEnvironment.DEV;
};

const requestVerifier = new DefaultRequestVerifier({
  realm: {
    customerCode: process.env.CSHIELD_CUSTOMER_CODE || "CMCCS",
    applicationId: process.env.CSHIELD_APPLICATION_ID || "cshield-embedded-sample",
    environment: resolveEnvironment(),
  },
  // Gốc URL JWKS KHÔNG cấu hình được — bake trong gói SDK (pack:uat/pack:prod). Xem SDK README §1.1.
});

const responseSigner = new DefaultResponseSigner(privateKeyProvider);

const shield = new CShield({
  requestVerifier,
  responseSigner,
  // Cửa sổ chống replay (giây) cho timestamp trong cs-proof. Mặc định 30 nếu bỏ qua.
  requestTimeoutSeconds: 60,
  // Ngưỡng trustLevel tối thiểu của thiết bị (L1..L5, mặc định "L1"). Thiết bị dưới ngưỡng ->
  // 403 CSHIELD_DEVICE_NOT_ALLOWED. Chỉnh theo route qua shield.middlewares({ minTrustLevel }).
  ...(process.env.CSHIELD_MIN_TRUST_LEVEL ? { minTrustLevel: process.env.CSHIELD_MIN_TRUST_LEVEL } : {}),
});

/* =====================================================
   3. API không cần verify / sign
===================================================== */
app.get("/test", (req, res) => {
  console.log(`[${new Date().toISOString()}] GET /test called`);
  res.json({ success: true, message: "Hello World" });
});

/* =====================================================
   3b. [DEBUG TẠM] Soi cấu hình JWKS thực tế của bản ĐANG DEPLOY — KHÔNG bảo vệ, mở bằng browser:
       https://<service>.onrender.com/debug/cshield
   Dùng để biết server verify token bằng domain nào (prod mshield vs uat c-shield-license) khi gặp
   401 CSHIELD_INVALID_ACCESS_TOKEN. XOÁ route này sau khi chẩn đoán xong.
       - envLicenseBaseUrl : giá trị env CSHIELD_LICENSE_BASE_URL (phải rỗng/null để dùng default)
       - bakedLicenseBaseUrl: URL bake trong gói SDK đang cài (bản prod phải là mshield.cmc.vn; nếu ra
         c-shield-license nghĩa là Render còn cache node_modules uat cũ)
       - effectiveBaseUrl  : URL server THỰC SỰ dùng = env?.trim() || baked
       - jwksKids          : kid lấy từ JWKS theo effectiveBaseUrl → phải chứa kid của token client
===================================================== */
app.get("/debug/cshield", async (req, res) => {
  let bakedLicenseBaseUrl = "(unknown)";
  try {
    bakedLicenseBaseUrl = require("nodejs-c-shield-sdk/dist/internal/device_key/licenseBaseUrl")
      .LICENSE_BASE_URL;
  } catch (e) {
    bakedLicenseBaseUrl = "(require failed: " + e.message + ")";
  }

  const envLicenseBaseUrl = process.env.CSHIELD_LICENSE_BASE_URL ?? null;
  const effectiveBaseUrl =
    (envLicenseBaseUrl && envLicenseBaseUrl.trim()) || bakedLicenseBaseUrl;

  const realm = `${process.env.CSHIELD_CUSTOMER_CODE || "CMCCS"}:${
    process.env.CSHIELD_APPLICATION_ID || "cshield-embedded-sample"
  }:${resolveEnvironment()}`.toLowerCase();
  const jwksUrl = `${effectiveBaseUrl}/api-server/v2/${realm}/.well-known/jwks.json`;

  let jwksKids = null;
  let jwksError = null;
  try {
    const r = await fetch(jwksUrl);
    if (!r.ok) {
      jwksError = `HTTP ${r.status}`;
    } else {
      const j = await r.json();
      jwksKids = (j.keys || []).map((k) => k.kid);
    }
  } catch (e) {
    jwksError = String(e);
  }

  res.json({
    envLicenseBaseUrl,
    bakedLicenseBaseUrl,
    effectiveBaseUrl,
    realm,
    jwksUrl,
    jwksKids,
    jwksError,
  });
});

/* =====================================================
   4. API verify request + sign response
===================================================== */
app.post("/verify-otp", ...shield.middlewares(), (req, res, next) => {
  try {
    const { otp } = req.body;

    if (otp !== "123456") {
      res.json({
        success: false,
        code: "INVALID_OTP",
        message: "Xac thuc OTP khong thanh cong",
      });
    } else {
      res.json({
        success: true,
        code: "OK",
        message: "Xac thuc OTP thanh cong",
      });
    }
  } catch (err) {
    next(err);
  }
});

/* =====================================================
   4b. Route demo cho trust nâng cao (để test client ensureTrust / requireFresh)
   - /payment  : đòi trust >= L4 → client phải CShieldSDK.ensureTrust(L4) (upgrade Play Integrity)
       trước khi gọi, nếu không sẽ 403 CSHIELD_DEVICE_NOT_ALLOWED.
   - /transfer : đòi L4 + attestation TƯƠI trong 5 phút (maxTrustAgeSeconds) → client phải
       ensureTrust(L4, requireFresh=true); trust cũ/thiếu `fresh` → 403 CSHIELD_TRUST_NOT_FRESH.
   Override theo env nếu cần: CSHIELD_SENSITIVE_MIN_TRUST / CSHIELD_SENSITIVE_MAX_AGE.
===================================================== */
const SENSITIVE_MIN_TRUST = process.env.CSHIELD_SENSITIVE_MIN_TRUST || "L4";
const SENSITIVE_MAX_AGE = Number(process.env.CSHIELD_SENSITIVE_MAX_AGE || 300);

app.post("/payment", ...shield.middlewares({ minTrustLevel: SENSITIVE_MIN_TRUST }), (req, res) => {
  res.json({ success: true, code: "OK", message: "Payment authorized (trust >= L4)" });
});

app.post(
  "/transfer",
  ...shield.middlewares({ minTrustLevel: SENSITIVE_MIN_TRUST, maxTrustAgeSeconds: SENSITIVE_MAX_AGE }),
  (req, res) => {
    res.json({ success: true, code: "OK", message: "Transfer authorized (fresh L4)" });
  }
);

/* =====================================================
   5. Error handler (phải đặt cuối cùng)

   5a. Log lỗi + toàn bộ chuỗi `cause` TRƯỚC khi giao cho SDK. SDK chỉ log err.message
       (vd "Invalid or expired access token") và không đưa cause vào onEvent — lý do thật
       (exp hết hạn, aud lệch realm, kid không có trong JWKS, lỗi fetch JWKS...) nằm ở
       err.cause. Middleware này chỉ log rồi next(err): KHÔNG ghi response, nên việc trả lỗi
       + ký response vẫn do shield.errorHandler() quyết định như cũ. Áp dụng cho MỌI exception.
===================================================== */
const util = require("util");

const describeCause = (cause) =>
  cause instanceof Error
    ? util.inspect(cause, { depth: 5 }) // gồm stack + cause lồng nhau (Error.cause)
    : typeof cause === "string"
      ? cause
      : util.inspect(cause, { depth: 5 });

app.use((err, req, res, next) => {
  const causes = [];
  for (let c = err?.cause, i = 0; c !== undefined && c !== null && i < 10; c = c?.cause, i++) {
    causes.push(describeCause(c));
    if (!(c instanceof Error)) break; // chuỗi/obj thường không có cause lồng tiếp
  }

  console.error(
    `[${new Date().toISOString()}] ${req.method} ${req.originalUrl} -> ${err?.name || "Error"}` +
      (err?.code ? ` [${err.code}]` : "") +
      (err?.status ? ` (${err.status})` : "") +
      `: ${err?.message}` +
      (causes.length ? "\n  cause: " + causes.join("\n  cause: ") : "")
  );
  // Lỗi không phải CShield (lỗi code app) → in thêm stack để debug.
  if (!err?.code?.startsWith?.("CSHIELD_") && err?.stack) console.error(err.stack);

  next(err);
});

app.use(shield.errorHandler());

/* =====================================================
   6. Graceful shutdown
===================================================== */
process.on("SIGTERM", () => {
  console.log("SIGTERM received, shutting down...");
  process.exit(0);
});
process.on("SIGINT", () => {
  console.log("SIGINT received, shutting down...");
  process.exit(0);
});

/* =====================================================
   7. Start server
===================================================== */
const PORT = process.env.PORT || 8080;
const HOST = process.env.HOST || "0.0.0.0";

app.listen(PORT, HOST, () => {
  console.log(`Server running at http://${HOST}:${PORT}`);
});
