# Pilot CORS verification — exact extension origin

Parent: #148 / #130. The API is browser-safe only if `WORKSTREAM_API_ORIGINS`
contains the pinned extension origin exactly.

## Required value

```text
WORKSTREAM_API_ORIGINS=chrome-extension://kceihmiobchfkkjmcmehbbociojgadap
```

Rules:

- No `*`, no regex, no `null`, no trailing slash, no `localhost` substitute.
- No `Access-Control-Allow-Credentials: true` for this origin.
- The extension id must stay `kceihmiobchfkkjmcmehbbociojgadap` (pinned in
  `extension/src/manifest.json`).

## Ops mitigation steps

1. Locate the deployed pilot API configuration (compose env file, service
   environment, or secret manager entry that supplies `WORKSTREAM_API_ORIGINS`).
2. Set it to the exact origin above. If the variable is a list, include the
   extension origin plus any other *explicit* app origins already approved for
   the pilot.
3. Confirm no credentialed CORS policy is enabled for that origin (extension
   calls use bearer sessions, not cookies).
4. Restart/redeploy the API so the config is read.
5. Verify with a browser/CI request from the pinned extension:
   - no CORS preflight failure in the service-worker console;
   - `/v1/session`, `/v1/submit` and `/v1/receipt` return with an
     `Access-Control-Allow-Origin` header equal to the exact extension origin;
   - `Access-Control-Allow-Credentials` is absent or `false`.
6. Re-run `Browser extension (MV3)` and `Extension localnet E2E (#176)` in CI;
   attach the green run URL to #148/#176.

If the deployed origin differs (for example an unpacked build with a different
id), do **not** widen the API allowlist. Rebuild with the pinned manifest key
or file a pilot-ops config change with the exact new origin.
