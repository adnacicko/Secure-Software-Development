import dotenv from "dotenv";
import path from "path";

console.log("Loading .env from:", path.resolve(__dirname, "../../.env"));
dotenv.config({ path: path.resolve(__dirname, "../../.env") });

export const config = {
 port: process.env.PORT || 3000,
 nodeEnv: process.env.NODE_ENV || "development",

 infobip: {
    apiKey: process.env.INFOBIP_API_KEY || "",
    baseUrl: process.env.INFOBIP_BASE_URL || "",
    sender: process.env.INFOBIP_SENDER || "InfoSMS",
  },

  smtpHost: process.env.SMTP_HOST!,
  smtpPort: Number(process.env.SMTP_PORT) || 465,
  smtpUser: process.env.SMTP_USER!,
  smtpPassword: process.env.SMTP_PASS!,
  smtpFrom: process.env.SMTP_FROM!,
  appUrl: process.env.APP_URL || 'http://localhost:3000',

  hcaptchaSecret: process.env.HCAPTCHA_SERVER_SECRET || "",
  hcaptchaSiteKey: process.env.HCAPTCHA_SITE_KEY || "",

  googleClientId: process.env.GOOGLE_CLIENT_ID ?? "",
  googleClientSecret: process.env.GOOGLE_CLIENT_SECRET ?? "",
  googleRedirectUri: process.env.GOOGLE_REDIRECT_URI ?? "",

  githubClientId: process.env.GITHUB_CLIENT_ID ?? "",
  githubClientSecret: process.env.GITHUB_CLIENT_SECRET ?? "",
  githubRedirectUri: process.env.GITHUB_REDIRECT_URI ?? "",
  
};

