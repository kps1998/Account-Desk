"use strict";
const el = id => document.getElementById(id);
let csrf;
async function session() {
  const response = await fetch("/api/session");
  if (!response.ok)
    throw Error("Could not load session.");
  const s = await response.json();
  csrf = s.csrf;
  el("guest").hidden = !!s.username;
  el("member").hidden = !s.username;
  el("welcome").textContent = s.username ? "Signed in as " + s.username : "";
}
async function post(route, body) {
  const r = await fetch("/api/" + route, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF": csrf
    },
    body: JSON.stringify(body)
  });
  if (!r.ok) {
    const data = await r.json().catch( () => ({}));
    throw Error(data.error || (r.status === 401 ? "Sign-in required or credentials declined." : "Request declined. Check your inputs and try again."));
  }
}
async function action(work, message) {
  const buttons = [...document.querySelectorAll("button")];
  buttons.forEach(b => b.disabled = true);
  try {
    await work();
    await session();
    el("status").textContent = message;
  } catch (e) {
    el("status").textContent = e.message;
    await session().catch( () => {}
    );
  } finally {
    buttons.forEach(b => b.disabled = false);
  }
}
el("access").onsubmit = e => {
  e.preventDefault();
  const route = e.submitter?.value || "login";
  action(async () => {
    await post(route, {
      username: el("handle").value,
      password: el("password").value
    });
    el("password").value = "";
  }
  , route === "login" ? "Signed in." : "Account created. Sign in to continue.");
}
;
el("change").onsubmit = e => {
  e.preventDefault();
  action(async () => {
    await post("account/password", {
      current: el("current").value,
      replacement: el("replacement").value
    });
    e.target.reset();
  }
  , "Password changed.");
}
;
el("logout").onclick = () => action( () => post("account/logout", {}), "Signed out.");
session().catch(e => {
  el("status").textContent = e.message;
}
);
