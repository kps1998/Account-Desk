# Account Desk

## Session Policy Lab

[Open the lab](wwwroot/policy.html) in a modern browser. Enter limits for idle time, absolute lifetime and recent authentication. Build a multi-device timeline, set expected outcomes and run it. Export the scenario and results as JSON. Load that file again to reproduce the scenario.

The lab models a single account. It allows a team to agree on exact boundaries and the scope of sign-out or password-change revocation before writing integration tests. The simulation takes no credentials. Run your resulting requirements against the actual application to verify its behavior. Run `node tests/policy.cjs` to check timeouts, freshness and revocation.

## Original ASP.NET identity demonstration

A small identity application that demonstrates one security-sensitive workflow from end to end. Create an account, sign in from two browsers, change the password in one and observe the other session become invalid on its next request.

![Account Desk sign-in and registration interface](docs/preview.png)

## Run the demo

Install the .NET 10 SDK. In the repository root run `dotnet run -- --urls http://127.0.0.1:5082`, then open http://127.0.0.1:5082. Register a fictional handle and password. Use a private window for the second session. After changing the password in the first window, reload the second window. The first remains signed in and the second returns to the login form.

## Identity and session design

ASP.NET Core Identity owns password hashing, password validation, lockout and security stamps. SQLite stores the Identity tables. A username is the only profile identifier. The UI never receives the stored password hash. Requests that change account state require a cookie plus a session-bound antiforgery token. The client obtains a fresh token after changing sign-in state.

The security stamp is checked on every authenticated request so a password change invalidates other sessions immediately on use. That deliberately trades an extra database lookup for predictable revocation in a small demo. Five unsuccessful password attempts lock an account for five minutes. Configuration is for loopback development. Public deployment requires HTTPS, operational key management, and a recovery process.

## Verify

From the root with .NET 10 and Node 22:

```sh
dotnet build
node tests/http.mjs
```

The HTTP test uses two independent cookie jars and a fresh SQLite database. It exercises rejected CSRF requests, duplicate registration, lockout after five failed attempts, wrong passwords, password changes, session revocation and logout. Set `ACCOUNT_DATA` to select a separate database directory when running manually.

## Origin

A fresh, AI-assisted implementation of the account-management portion of the earlier users/employee solution. The employee workflow has its own project. The original authentication implementation and seed records were replaced.
