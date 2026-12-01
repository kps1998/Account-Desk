import assert from "node:assert/strict";
import {spawn} from "node:child_process";
import {mkdtemp, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {once} from "node:events";
import {createInterface} from "node:readline";

const dir = await mkdtemp(join(tmpdir(), "portfolio-test-"));
const server = spawn("dotnet", ["bin/Debug/net10.0/AccountDesk.dll", "--urls", "http://127.0.0.1:0"], {
  env: {
    ...process.env,
    ACCOUNT_DATA: dir
  },
  stdio: ["ignore", "pipe", "inherit"]
});
const closed = once(server, "close");
const lines = createInterface({
  input: server.stdout
});
const timeout = setTimeout( () => server.kill(), 30000);
try {
  let base;
  for await(const line of lines) {
    const match = line.match(/Now listening on: (http:\/\/127\.0\.0\.1:\d+)/);
    if (match) {
      base = match[1];
      break;
    }
  }
  assert.ok(base, "Server did not report a listening port");
  assert.equal((await fetch(base + "/")).status, 200);
  class Browser {
    cookies = new Map();
    csrf = "";
    async send(path, body, includeToken=true) {
      const headers = {
        Cookie: [...this.cookies].map( ([k,v]) => k + "=" + v).join("; ")
      };
      if (body) {
        headers["Content-Type"] = "application/json";
        if (includeToken)
          headers["X-CSRF"] = this.csrf;
      }
      const r = await fetch(base + "/api/" + path, {
        method: body ? "POST" : "GET",
        headers,
        body: body ? JSON.stringify(body) : undefined
      });
      for (const h of r.headers.getSetCookie()) {
        const pair = h.split(";")[0];
        const i = pair.indexOf("=");
        this.cookies.set(pair.slice(0, i), pair.slice(i + 1));
      }
      return r;
    }
    async session() {
      const r = await this.send("session");
      assert.equal(r.status, 200);
      const value = await r.json();
      this.csrf = value.csrf;
      return value.username;
    }
  }
  const first = new Browser()
    , second = new Browser();
  const username = "demo-member";
  const credentials = {
    username,
    password: "ExamplePass1234"
  };
  assert.equal(await first.session(), null);
  assert.equal((await first.send("register", credentials, false)).status, 400);
  assert.equal((await first.send("account/logout", {})).status, 401);
  assert.equal((await first.send("register", credentials)).status, 201);
  assert.equal((await first.send("register", credentials)).status, 400);
  assert.equal((await first.send("login", {
    ...credentials,
    password: "WrongExample123"
  })).status, 401);
  for (const client of [first, second]) {
    await client.session();
    assert.equal((await client.send("login", credentials)).status, 204);
    assert.equal(await client.session(), username);
  }
  const replacement = "AnotherExample456";
  assert.equal((await first.send("account/password", {
    current: credentials.password,
    replacement
  })).status, 204);
  assert.equal(await first.session(), username);
  assert.equal(await second.session(), null);
  assert.equal((await first.send("account/logout", {})).status, 204);
  assert.equal(await first.session(), null);
  assert.equal((await first.send("login", credentials)).status, 401);
  assert.equal((await first.send("login", {
    username,
    password: replacement
  })).status, 204);
  // Exercise the lockout boundary on a second account with its own cookie jar.
  const locked = new Browser();
  await locked.session();
  const alternate = {username: "lockout-case", password: "SecondExample123"};
  assert.equal((await locked.send("register", alternate)).status, 201);
  for (let i = 0; i < 5; i++) {
    assert.equal((await locked.send("login", {...alternate, password: "WrongExample123"})).status, 401);
  }
  assert.equal((await locked.send("login", alternate)).status, 401);
  assert.equal(await locked.session(), null);
  console.log("CSRF, registration, login, password change, session revocation and logout passed.");
} finally {
  clearTimeout(timeout);
  server.kill();
  await closed;
  await rm(dir, {
    recursive: true,
    force: true,
    maxRetries: 3,
    retryDelay: 200
  });
}
