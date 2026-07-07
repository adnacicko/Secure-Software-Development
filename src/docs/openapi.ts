import { OpenAPIV3 } from "openapi-types";
import { config } from "../config";

export const openApiSpec: OpenAPIV3.Document = {
  openapi: "3.0.0",
  info: {
    title: "IBU SSSD API",
    version: "1.0.0",
    description: "API documentation for the IBU SSSD project",
  },
  servers: [{ url: `${config.appUrl}/api`, description: "Local server" }],
  components: {
    securitySchemes: {
      cookieAuth: {
        type: "apiKey",
        in: "cookie",
        name: "access_token",
        description: "JWT access token stored in HttpOnly cookie",
      },
      adminAuth: {
        type: "apiKey",
        in: "cookie",
        name: "access_token",
        description: "Requires admin role",
      },
    },
    schemas: {
      ErrorResponse: {
        type: "object",
        properties: {
          success: { type: "boolean", example: false },
          message: { type: "string" },
          errors: { type: "array", items: { type: "string" } },
        },
      },
      User: {
        type: "object",
        properties: {
          id: { type: "integer" },
          username: { type: "string" },
          email: { type: "string" },
          role: { type: "string", enum: ["user", "admin"] },
          is_blocked: { type: "boolean" },
          is_verified: { type: "boolean" },
          is_2fa_enabled: { type: "boolean" },
        },
      },
    },
  },
  tags: [
    { name: "Health", description: "Server liveness check" },
    { name: "Auth", description: "Registration, login, 2FA, password reset, email verification" },
    { name: "Session", description: "Session management (tokens, logout, current user)" },
    { name: "SSO", description: "Google / GitHub OAuth login" },
    { name: "Admin", description: "Administrative endpoints" },
    { name: "User", description: "User‑specific endpoints (sessions, devices, recovery codes)" },
  ],
  paths: {
    "/": {
      get: {
        tags: ["Health"],
        summary: "Root endpoint",
        operationId: "root",
        responses: {
          "200": {
            description: "API is alive",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { status: { type: "string", example: "Hello World" } },
                },
              },
            },
          },
        },
      },
    },
    "/health": {
      get: {
        tags: ["Health"],
        summary: "Health check",
        operationId: "healthCheck",
        responses: {
          "200": {
            description: "Server is healthy",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { status: { type: "string", example: "ok" } },
                  required: ["status"],
                },
              },
            },
          },
        },
      },
    },
    "/register": {
      post: {
        tags: ["Auth"],
        operationId: "registerUser",
        summary: "Register a new user",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["fullName", "username", "password", "email", "phone"],
                properties: {
                  fullName: { type: "string", minLength: 3, maxLength: 100, example: "Adna Čičko" },
                  username: { type: "string", minLength: 4, pattern: "^[a-zA-Z0-9]+$", example: "adnacicko" },
                  password: { type: "string", minLength: 8, example: "Adna123!" },
                  email: { type: "string", format: "email", example: "adnacicko@example.com" },
                  phone: { type: "string", example: "+38761000000" },
                },
              },
            },
          },
        },
        responses: {
          "200": { description: "User registered. Verification email sent.", content: { "application/json": { schema: { type: "object", properties: { success: { type: "boolean", example: true }, message: { type: "string" } } } } } },
          "400": { description: "Validation error", content: { "application/json": { schema: { $ref: "#/components/schemas/ErrorResponse" } } } },
          "500": { description: "Internal server error", content: { "application/json": { schema: { $ref: "#/components/schemas/ErrorResponse" } } } },
        },
      },
    },
    "/login": {
      post: {
        tags: ["Auth"],
        operationId: "loginUser",
        summary: "Login with username or email",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["identifier", "password"],
                properties: {
                  identifier: { type: "string", example: "adnacicko" },
                  password: { type: "string", example: "Adna123!" },
                  "h-captcha-response": { type: "string", description: "Required after multiple failed attempts" },
                  twoFaMethod: { type: "string", enum: ["sms", "email"], default: "sms" },
                },
              },
            },
          },
        },
        responses: {
          "200": { description: "2FA code sent or trusted device login", content: { "application/json": { schema: { type: "object", properties: { success: { type: "boolean" }, message: { type: "string" }, requires2FASetup: { type: "boolean" }, trustedDevice: { type: "boolean" }, data: { type: "object" } } } } } },
          "400": { description: "Validation error", content: { "application/json": { schema: { $ref: "#/components/schemas/ErrorResponse" } } } },
          "403": { description: "Account blocked" },
          "500": { description: "Internal server error" },
        },
      },
    },
    "/auth/2fa": {
      post: {
        tags: ["Auth"],
        summary: "Verify 2FA code (SMS or email) or use recovery code",
        operationId: "verify2FA",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                oneOf: [
                  { required: ["code"], properties: { phoneNumber: { type: "string" }, email: { type: "string" }, code: { type: "string", pattern: "^\\d{6}$" }, trustDevice: { type: "boolean" }, twoFaMethod: { type: "string", enum: ["sms", "email"] } } },
                  { required: ["recoveryCode"], properties: { recoveryCode: { type: "string" }, email: { type: "string" }, phoneNumber: { type: "string" } } },
                ],
              },
            },
          },
        },
        responses: {
          "200": { description: "2FA verification successful", content: { "application/json": { schema: { type: "object", properties: { success: { type: "boolean", example: true }, message: { type: "string" } } } } } },
          "401": { description: "Invalid code or recovery code" },
          "400": { description: "Missing required fields" },
        },
      },
    },
    "/auth/2fa/setup": {
      post: {
        tags: ["Auth"],
        summary: "Setup 2FA (generate QR code)",
        operationId: "setup2FA",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["email"], properties: { email: { type: "string", format: "email" } } },
            },
          },
        },
        responses: {
          "200": { description: "QR code generated", content: { "application/json": { schema: { type: "object", properties: { secret: { type: "string" }, qrCode: { type: "string" } } } } } },
          "400": { description: "Missing email" },
        },
      },
    },
    "/auth/2fa/verify": {
      post: {
        tags: ["Auth"],
        summary: "Verify and enable 2FA after scanning QR code",
        operationId: "verify22FA",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["email", "token"], properties: { email: { type: "string", format: "email" }, token: { type: "string", pattern: "^\\d{6}$" } } },
            },
          },
        },
        responses: {
          "200": { description: "2FA enabled successfully" },
          "401": { description: "Invalid token" },
        },
      },
    },
    "/verify-email": {
      get: {
        tags: ["Auth"],
        summary: "Verify email address with token",
        operationId: "verifyEmail",
        parameters: [{ name: "token", in: "query", required: true, schema: { type: "string" } }],
        responses: {
          "200": { description: "Email verified successfully" },
          "400": { description: "Invalid or expired token" },
        },
      },
    },
    "/forgot-password": {
      post: {
        tags: ["Auth"],
        summary: "Request password reset link",
        operationId: "forgotPassword",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["email"], properties: { email: { type: "string", format: "email" }, "h-captcha-response": { type: "string" } } },
            },
          },
        },
        responses: {
          "200": { description: "Reset email sent if account exists" },
          "400": { description: "Validation error" },
          "429": { description: "Too many requests" },
        },
      },
    },
    "/reset-password": {
      post: {
        tags: ["Auth"],
        summary: "Reset password using token from email",
        operationId: "resetPassword",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["token", "newPassword"], properties: { token: { type: "string" }, newPassword: { type: "string", minLength: 8 } } },
            },
          },
        },
        responses: {
          "200": { description: "Password changed successfully" },
          "400": { description: "Invalid token or weak password" },
        },
      },
    },
    "/google-login": {
      get: {
        tags: ["SSO"],
        summary: "Get Google OAuth login URL",
        operationId: "googleLogin",
        responses: {
          "200": { description: "Auth URL generated", content: { "application/json": { schema: { type: "object", properties: { authUrl: { type: "string" } } } } } },
        },
      },
    },
    "/google-callback": {
      get: {
        tags: ["SSO"],
        summary: "Google OAuth callback",
        operationId: "googleCallback",
        parameters: [
          { name: "code", in: "query", required: true, schema: { type: "string" } },
          { name: "state", in: "query", required: false, schema: { type: "string" } },
        ],
        responses: { "302": { description: "Redirect to frontend with result" } },
      },
    },
    "/github-login": {
      get: {
        tags: ["SSO"],
        summary: "Get GitHub OAuth login URL",
        operationId: "githubLogin",
        responses: {
          "200": { description: "Auth URL generated", content: { "application/json": { schema: { type: "object", properties: { authUrl: { type: "string" } } } } } },
        },
      },
    },
    "/github-callback": {
      get: {
        tags: ["SSO"],
        summary: "GitHub OAuth callback",
        operationId: "githubCallback",
        parameters: [
          { name: "code", in: "query", required: true, schema: { type: "string" } },
          { name: "state", in: "query", required: true, schema: { type: "string" } },
        ],
        responses: { "302": { description: "Redirect to frontend with result" } },
      },
    },
    "/auth/sso-2fa": {
      post: {
        tags: ["SSO", "Auth"],
        summary: "Complete SSO login with 2FA code",
        operationId: "sso2faVerify",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["pendingToken", "code"], properties: { pendingToken: { type: "string" }, code: { type: "string", pattern: "^\\d{6}$" }, twoFaMethod: { type: "string", enum: ["sms", "email"] } } },
            },
          },
        },
        responses: { "200": { description: "Login successful" }, "401": { description: "Invalid code or expired token" } },
      },
    },
    "/auth/sso-2fa/send": {
      post: {
        tags: ["SSO", "Auth"],
        summary: "Send 2FA code for SSO login",
        operationId: "sso2faSend",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["pendingToken"], properties: { pendingToken: { type: "string" }, twoFaMethod: { type: "string", enum: ["sms", "email"] } } },
            },
          },
        },
        responses: { "200": { description: "Code sent" }, "400": { description: "Missing phone or email" } },
      },
    },
    "/auth/refresh": {
      post: {
        tags: ["Session"],
        summary: "Refresh access token using refresh token cookie",
        operationId: "refreshTokens",
        responses: {
          "200": { description: "Tokens refreshed", content: { "application/json": { schema: { type: "object", properties: { status: { type: "string", example: "ok" } } } } } },
          "401": { description: "Invalid or missing refresh token" },
        },
        security: [{ cookieAuth: [] }],
      },
    },
    "/auth/logout": {
      post: {
        tags: ["Session"],
        summary: "Logout and revoke refresh token",
        operationId: "logout",
        responses: { "200": { description: "Logged out", content: { "application/json": { schema: { type: "object", properties: { status: { type: "string", example: "ok" } } } } } } },
        security: [{ cookieAuth: [] }],
      },
    },
    "/me": {
      get: {
        tags: ["Session"],
        summary: "Get current authenticated user",
        operationId: "getCurrentUser",
        responses: {
          "200": { description: "User data", content: { "application/json": { schema: { type: "object", properties: { user: { type: "object", properties: { sub: { type: "string" }, email: { type: "string" }, username: { type: "string" }, role: { type: "string" } } } } } } } },
          "401": { description: "Not authenticated" },
        },
        security: [{ cookieAuth: [] }],
      },
    },
    "/auth/change-password": {
      post: {
        tags: ["Auth", "User"],
        summary: "Change password (authenticated users)",
        operationId: "changePassword",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["currentPassword", "newPassword"], properties: { currentPassword: { type: "string" }, newPassword: { type: "string", minLength: 8 } } },
            },
          },
        },
        responses: {
          "200": { description: "Password changed, session invalidated" },
          "400": { description: "Weak or breached password" },
          "401": { description: "Current password incorrect" },
        },
        security: [{ cookieAuth: [] }],
      },
    },
    "/auth/recovery-codes/generate": {
      post: {
        tags: ["Auth", "User"],
        summary: "Generate new 2FA recovery codes",
        operationId: "generateRecoveryCodes",
        responses: {
          "200": { description: "List of recovery codes", content: { "application/json": { schema: { type: "object", properties: { success: { type: "boolean" }, codes: { type: "array", items: { type: "string" } } } } } } },
        },
        security: [{ cookieAuth: [] }],
      },
    },
    "/auth/2fa/resend": {
      post: {
        tags: ["Auth"],
        summary: "Resend 2FA verification code",
        operationId: "resend2fa",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["identifier"], properties: { identifier: { type: "string" }, twoFaMethod: { type: "string", enum: ["sms", "email"] } } },
            },
          },
        },
        responses: { "200": { description: "Code resent" }, "404": { description: "User not found" } },
      },
    },
    "/sessions": {
      get: {
        tags: ["User", "Session"],
        summary: "List active sessions for current user",
        operationId: "listSessions",
        responses: {
          "200": { description: "List of refresh tokens", content: { "application/json": { schema: { type: "object", properties: { sessions: { type: "array", items: { type: "object", properties: { jti: { type: "string" }, issued_at: { type: "string" }, expires_at: { type: "string" }, user_agent: { type: "string" }, ip: { type: "string" } } } } } } } } },
        },
        security: [{ cookieAuth: [] }],
      },
    },
    "/sessions/{jti}": {
      delete: {
        tags: ["User", "Session"],
        summary: "Revoke a specific session (logout from device)",
        operationId: "revokeSession",
        parameters: [{ name: "jti", in: "path", required: true, schema: { type: "string" } }],
        responses: { "200": { description: "Session revoked" } },
        security: [{ cookieAuth: [] }],
      },
    },
    "/devices": {
      get: {
        tags: ["User"],
        summary: "List trusted devices",
        operationId: "listTrustedDevices",
        responses: {
          "200": { description: "List of trusted devices", content: { "application/json": { schema: { type: "object", properties: { devices: { type: "array", items: { type: "object", properties: { id: { type: "integer" }, device_token: { type: "string" }, user_agent: { type: "string" }, ip: { type: "string" }, created_at: { type: "string" }, expires_at: { type: "string" } } } } } } } } },
        },
        security: [{ cookieAuth: [] }],
      },
    },
    "/devices/{id}": {
      delete: {
        tags: ["User"],
        summary: "Revoke a trusted device",
        operationId: "revokeDevice",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        responses: { "200": { description: "Device removed" } },
        security: [{ cookieAuth: [] }],
      },
    },
    "/admin/users": {
      get: {
        tags: ["Admin"],
        summary: "List all users (admin only)",
        operationId: "adminListUsers",
        responses: {
          "200": { description: "List of users", content: { "application/json": { schema: { type: "object", properties: { users: { type: "array", items: { $ref: "#/components/schemas/User" } } } } } } },
        },
        security: [{ adminAuth: [] }],
      },
    },
    "/admin/users/{id}/block": {
      post: {
        tags: ["Admin"],
        summary: "Block a user",
        operationId: "adminBlockUser",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        responses: { "200": { description: "User blocked" } },
        security: [{ adminAuth: [] }],
      },
    },
    "/admin/users/{id}/unblock": {
      post: {
        tags: ["Admin"],
        summary: "Unblock a user",
        operationId: "adminUnblockUser",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        responses: { "200": { description: "User unblocked" } },
        security: [{ adminAuth: [] }],
      },
    },
    "/admin/users/{id}/role": {
      patch: {
        tags: ["Admin"],
        summary: "Change user role",
        operationId: "adminChangeRole",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["role"], properties: { role: { type: "string", enum: ["admin", "user"] } } },
            },
          },
        },
        responses: { "200": { description: "Role updated" } },
        security: [{ adminAuth: [] }],
      },
    },
    "/admin/logs": {
      get: {
        tags: ["Admin"],
        summary: "View audit logs (admin only)",
        operationId: "adminGetLogs",
        parameters: [
          { name: "page", in: "query", schema: { type: "integer", default: 1 } },
          { name: "limit", in: "query", schema: { type: "integer", default: 30, maximum: 100 } },
          { name: "action", in: "query", schema: { type: "string" } },
          { name: "ip", in: "query", schema: { type: "string" } },
        ],
        responses: {
          "200": { description: "Paginated audit logs", content: { "application/json": { schema: { type: "object", properties: { logs: { type: "array", items: { type: "object", properties: { id: { type: "integer" }, actor_id: { type: "integer" }, actor_role: { type: "string" }, action: { type: "string" }, object: { type: "string" }, object_id: { type: "string" }, ip_address: { type: "string" }, created_at: { type: "string" } } } } } } } } },
        },
        security: [{ adminAuth: [] }],
      },
    },
    "/admin/reserved-usernames": {
      get: {
        tags: ["Admin"],
        summary: "List reserved usernames",
        operationId: "adminListReservedUsernames",
        responses: {
          "200": { description: "List of reserved usernames", content: { "application/json": { schema: { type: "object", properties: { reserved: { type: "array", items: { type: "object", properties: { id: { type: "integer" }, username: { type: "string" }, created_at: { type: "string" } } } } } } } } },
        },
        security: [{ adminAuth: [] }],
      },
      post: {
        tags: ["Admin"],
        summary: "Add a reserved username",
        operationId: "adminAddReservedUsername",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: { type: "object", required: ["username"], properties: { username: { type: "string" } } },
            },
          },
        },
        responses: { "200": { description: "Username reserved" }, "400": { description: "Already reserved" } },
        security: [{ adminAuth: [] }],
      },
    },
    "/admin/reserved-usernames/{id}": {
      delete: {
        tags: ["Admin"],
        summary: "Remove a reserved username",
        operationId: "adminDeleteReservedUsername",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        responses: { "200": { description: "Removed" }, "404": { description: "Not found" } },
        security: [{ adminAuth: [] }],
      },
    },
  },
};