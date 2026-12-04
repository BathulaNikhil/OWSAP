# 2. Input, output, and trust

## Intent

Treat all external input as untrusted. Separate data from commands. Encode output for the context that will consume it.

## Practices

- Validate on the server with allowlists where possible.
- Use parameterized queries / safe APIs — never string-build SQL, shell, or LDAP.
- Encode for HTML, URL, JS, or CSS context as needed (XSS defense).
- Do not trust client-side validation alone.
- Cap size, rate, and nesting depth on parsers and uploads.

## Maps to

- Top 10: **A05** Injection
- Attack components: **AC-01**, **AC-04**
- Executable checks: `CHK-BODY-SQL`, `CHK-BODY-XSS`, `CHK-HDR-XCTO`
