// The script of the three pages that handle passwords (log in, sign up,
// change password and passkeys). It runs OPAQUE in the browser, with the
// same Rust code the apps use, compiled to WebAssembly: the password never
// leaves this page. The forms still submit as plain HTML forms; this only
// fills in their hidden OPAQUE fields first, and removes the passwords.
//
// Passkeys use the browser's WebAuthn API, which only scripts can reach.
"use strict";

(function () {
  const me = document.currentScript;
  let ready = null;

  // Loads the OPAQUE code once, checking the .wasm file's hash too.
  function opaque() {
    if (!ready) {
      const request = new Request(me.dataset.wasm, {
        integrity: me.dataset.wasmIntegrity,
      });
      ready = wasm_bindgen({ module_or_path: request }).then(() => wasm_bindgen);
    }
    return ready;
  }

  function byId(id) {
    return document.getElementById(id);
  }

  // A problem, said at once by screen readers (the element is an alert).
  function problem(text, field) {
    const box = byId("script-problem");
    box.querySelector("span").textContent = text;
    box.hidden = false;
    for (const input of document.querySelectorAll("[aria-invalid]")) {
      input.removeAttribute("aria-invalid");
    }
    if (field) {
      field.setAttribute("aria-invalid", "true");
      field.focus();
    }
  }

  // What is going on, for a step that takes a moment.
  function working(form, text) {
    const status = byId("script-status");
    status.textContent = text || "";
    for (const button of form.querySelectorAll("button")) {
      button.disabled = !!text;
    }
    form.setAttribute("aria-busy", text ? "true" : "false");
  }

  async function post(url, body) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify(body),
    });
    let answer;
    try {
      answer = await response.json();
    } catch (e) {
      throw new Error("The server did not answer properly. Try again.");
    }
    if (!response.ok) {
      const error = new Error(answer.problem || "Something went wrong. Try again.");
      error.field = answer.field;
      throw error;
    }
    return answer;
  }

  function set(form, name, value) {
    form.elements[name].value = value;
  }

  // Sends the form without its passwords: disabled fields are not sent.
  function submitWithout(form, names) {
    for (const name of names) {
      form.elements[name].disabled = true;
    }
    form.submit();
  }

  function fieldOf(form, name) {
    return name && form.elements[name] ? form.elements[name] : null;
  }

  // --- log in ---------------------------------------------------------------

  async function logIn(form) {
    const password = form.elements.password.value;
    const o = await opaque();
    const login = new o.PasswordLogin(password);
    const answer = await post("/login/start", {
      username: form.elements.username.value,
      request: login.request,
    });
    let finalization;
    try {
      finalization = login.finish(password, answer.response);
    } catch (e) {
      const error = new Error("Wrong username or password.");
      error.field = "password";
      throw error;
    }
    set(form, "login_id", answer.id);
    set(form, "finalization", finalization);
    submitWithout(form, ["password"]);
  }

  // --- sign up --------------------------------------------------------------

  async function signUp(form) {
    const password = form.elements.password.value;
    if (password !== form.elements.confirm.value) {
      const error = new Error("The two passwords are different.");
      error.field = "confirm";
      throw error;
    }
    const o = await opaque();
    const bad = o.newPasswordProblem(password);
    if (bad) {
      const error = new Error(capitalize(bad));
      error.field = "password";
      throw error;
    }
    const setup = new o.PasswordSetup(password);
    const answer = await post("/signup/start", {
      username: form.elements.username.value,
      note: form.elements.note ? form.elements.note.value : "",
      invite: form.elements.invite ? form.elements.invite.value : "",
      request: setup.request,
    });
    set(form, "signup_id", answer.id);
    set(form, "record", setup.finish(password, answer.response));
    submitWithout(form, ["password", "confirm"]);
  }

  // --- change password ------------------------------------------------------

  async function changePassword(form) {
    const current = form.elements.current.value;
    const fresh = form.elements.new.value;
    if (fresh !== form.elements.confirm.value) {
      const error = new Error("The two new passwords are different.");
      error.field = "confirm";
      throw error;
    }
    const o = await opaque();
    const bad = o.newPasswordProblem(fresh);
    if (bad) {
      const error = new Error(capitalize(bad));
      error.field = "new";
      throw error;
    }
    const login = new o.PasswordLogin(current);
    const setup = new o.PasswordSetup(fresh);
    const answer = await post("/account/password/start", {
      csrf: form.elements.csrf.value,
      login: login.request,
      registration: setup.request,
    });
    let finalization;
    try {
      finalization = login.finish(current, answer.login);
    } catch (e) {
      const error = new Error("Your current password is not right.");
      error.field = "current";
      throw error;
    }
    set(form, "change_id", answer.id);
    set(form, "finalization", finalization);
    set(form, "record", setup.finish(fresh, answer.registration));
    submitWithout(form, ["current", "new", "confirm"]);
  }

  function capitalize(text) {
    text = text.trim().replace(/\.$/, "");
    return text.charAt(0).toUpperCase() + text.slice(1) + ".";
  }

  const steps = { login: logIn, signup: signUp, change: changePassword };

  for (const form of document.querySelectorAll("form[data-opaque]")) {
    const step = steps[form.dataset.opaque];
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("script-problem").hidden = true;
      working(form, "Checking. This takes a few seconds.");
      try {
        await step(form);
      } catch (e) {
        working(form, "");
        problem(e.message || String(e), fieldOf(form, e.field));
      }
    });
  }

  // --- passkeys -------------------------------------------------------------

  // Base64url, as WebAuthn's JSON has it, by the same Rust code as the
  // rest (base64 crate), set once the WebAssembly is loaded.
  let b64 = null;

  function fromBase64url(text) {
    return b64.fromBase64url(text).buffer;
  }

  function toBase64url(buffer) {
    return b64.toBase64url(new Uint8Array(buffer));
  }

  function optional(buffer) {
    return buffer ? toBase64url(buffer) : null;
  }

  function credentialJson(credential) {
    const r = credential.response;
    const response = {
      clientDataJSON: toBase64url(r.clientDataJSON),
    };
    if (r.attestationObject) {
      response.attestationObject = toBase64url(r.attestationObject);
      response.transports = r.getTransports ? r.getTransports() : null;
    } else {
      response.authenticatorData = toBase64url(r.authenticatorData);
      response.signature = toBase64url(r.signature);
      response.userHandle = optional(r.userHandle);
    }
    return {
      id: credential.id,
      rawId: toBase64url(credential.rawId),
      type: credential.type,
      response: response,
      extensions: credential.getClientExtensionResults(),
    };
  }

  function withBuffers(list) {
    return (list || []).map((c) => Object.assign({}, c, { id: fromBase64url(c.id) }));
  }

  // Passkeys are offered only where the browser has them.
  if (window.PublicKeyCredential) {
    for (const part of document.querySelectorAll("[data-passkeys]")) {
      part.hidden = false;
    }
  }

  const passkeyLogin = byId("passkey-login");
  if (passkeyLogin) {
    passkeyLogin.addEventListener("click", async () => {
      const form = passkeyLogin.form || passkeyLogin.closest("section");
      byId("script-problem").hidden = true;
      working(form, "Waiting for your passkey.");
      try {
        b64 = await opaque();
        const start = await post("/login/passkey/start", {});
        const options = start.options.publicKey;
        options.challenge = fromBase64url(options.challenge);
        options.allowCredentials = withBuffers(options.allowCredentials);
        const credential = await navigator.credentials.get({ publicKey: options });
        const done = await post("/login/passkey/finish", {
          id: start.id,
          credential: credentialJson(credential),
          next: passkeyLogin.dataset.next || "",
        });
        window.location.assign(done.redirect);
      } catch (e) {
        working(form, "");
        problem(
          e.name === "NotAllowedError"
            ? "No passkey was used. Try again, or log in with your password."
            : e.message || String(e),
          passkeyLogin
        );
      }
    });
  }

  const passkeyAdd = byId("passkey-add");
  if (passkeyAdd) {
    const form = passkeyAdd.closest("form");
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      byId("script-problem").hidden = true;
      working(form, "Waiting for your passkey.");
      try {
        b64 = await opaque();
        const csrf = form.elements.csrf.value;
        const start = await post("/account/passkeys/start", { csrf: csrf });
        const options = start.options.publicKey;
        options.challenge = fromBase64url(options.challenge);
        options.user.id = fromBase64url(options.user.id);
        options.excludeCredentials = withBuffers(options.excludeCredentials);
        const credential = await navigator.credentials.create({ publicKey: options });
        const done = await post("/account/passkeys/finish", {
          csrf: csrf,
          id: start.id,
          name: form.elements.name.value,
          credential: credentialJson(credential),
        });
        working(form, "");
        showAdded(done);
      } catch (e) {
        working(form, "");
        problem(
          e.name === "NotAllowedError"
            ? "No passkey was made. Try again when you are ready."
            : e.message || String(e),
          form.elements.name
        );
      }
    });
  }

  // Says the passkey was added, with backup codes if it brought the first.
  function showAdded(done) {
    const box = byId("passkey-added");
    box.querySelector("p").textContent = done.message;
    const list = box.querySelector("ol");
    list.replaceChildren();
    for (const code of done.backup_codes || []) {
      const item = document.createElement("li");
      item.textContent = code;
      list.appendChild(item);
    }
    box.querySelector(".codes").hidden = !(done.backup_codes || []).length;
    box.hidden = false;
    box.focus();
  }
})();
