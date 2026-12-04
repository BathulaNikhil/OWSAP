# 6. Logging and failures

## Intent

If you cannot see attacks or your app fails open, design and code controls will not save you in production.

## Practices

- Log authentication failures, access denials, admin actions, and integrity events.
- Alert on suspicious patterns — logs without eyes are not a control.
- Do not log secrets or unnecessary PII.
- Protect log integrity and retention.
- On security-critical paths, fail closed; return generic errors to clients.

## Maps to

- Top 10: **A09** Logging and Alerting Failures, **A10** Mishandling of Exceptional Conditions
- Attack components: **AC-09**, **AC-10**
- Executable checks: `CHK-BODY-STACK`, `CHK-BODY-EXCEPTION`, `CHK-HDR-SERVER`
