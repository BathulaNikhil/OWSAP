# 3. Identity and access

## Intent

Know who the user is (authentication) and what they may do (authorization) on every sensitive request.

## Practices

- Use proven session/token libraries; set secure cookie flags; rotate on login.
- Authorize per object and per action (not only “logged in”).
- Prefer short-lived tokens; protect password reset and MFA recovery.
- Rate-limit authentication and sensitive actions.
- Centralize access checks; avoid copy-paste allow/deny logic.

## Maps to

- Top 10: **A01** Broken Access Control, **A07** Authentication Failures
- Attack components: **AC-02**, **AC-03**
- Executable checks: `CHK-COOKIE-SECURE`, `CHK-COOKIE-HTTPONLY`, `CHK-COOKIE-SAMESITE`, `CHK-PATH-ADMIN`
