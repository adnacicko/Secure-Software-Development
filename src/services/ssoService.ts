import { google } from "googleapis";
import { config } from "../config";
import crypto from "crypto";

export const issuedStates = new Set<string>();

export function getGoogleAuthUrl(): string {
  const client = new google.auth.OAuth2(
    config.googleClientId,
    config.googleClientSecret,
    config.googleRedirectUri
  );
  return client.generateAuthUrl({
    access_type: "offline",
    prompt: "consent",
    scope: ["openid", "email", "profile"],
  });
}

export async function getGoogleUserInfo(code: string) {
  const client = new google.auth.OAuth2(
    config.googleClientId,
    config.googleClientSecret,
    config.googleRedirectUri
  );
  const { tokens } = await client.getToken(code);
  client.setCredentials(tokens);
  const oauth2 = google.oauth2({ version: "v2", auth: client });
  const { data } = await oauth2.userinfo.get();
  return {
    email: data.email ?? "",
    firstName: data.given_name ?? "",
    lastName: data.family_name ?? "",
  };
}


export function getGithubAuthUrl(): string {
  const state = crypto.randomBytes(16).toString("hex");
  issuedStates.add(state);

  const params = new URLSearchParams({
    client_id: config.githubClientId,
    redirect_uri: config.githubRedirectUri,
    scope: "read:user user:email",
    state,
    allow_signup: "false",
  });
  return `https://github.com/login/oauth/authorize?${params}`;
}

export async function getGithubUserInfo(code: string) {
  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      client_id: config.githubClientId,
      client_secret: config.githubClientSecret,
      code,
      redirect_uri: config.githubRedirectUri,
    }),
  });

  const { access_token } = (await tokenRes.json()) as { access_token?: string };
  if (!access_token) throw new Error("no_token");

  const userRes = await fetch("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${access_token}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "ssd2026-app",
    },
  });

  const user = (await userRes.json()) as {
    login: string;
    name: string | null;
    email: string | null;
  };

  let email = user.email ?? "";
  if (!email) {
    const emailsRes = await fetch("https://api.github.com/user/emails", {
      headers: {
        Authorization: `Bearer ${access_token}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "ssd2026-app",
      },
    });
    const emails = (await emailsRes.json()) as Array<{
      email: string;
      primary: boolean;
      verified: boolean;
    }>;
    const primary = emails.find(e => e.primary && e.verified)
      ?? emails.find(e => e.verified)
      ?? emails[0];
    email = primary?.email ?? "";
  }

  const [firstName = "", ...rest] = (user.name ?? user.login).split(" ");
  return {
    email,
    firstName,
    lastName: rest.join(" "),
  };
}