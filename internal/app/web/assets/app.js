(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const VIEWS = [
    "loading",
    "setup-view",
    "login-view",
    "totp-setup-view",
    "pending-setup-view",
    "totp-login-view",
    "dashboard-view",
  ];

  const state = {
    username: "",
    password: null,
    wrapped: null,
    vaultKey: null,
    servers: [],
    currentSecret: "",
  };

  function showView(id) {
    for (const v of VIEWS) $(v).hidden = v !== id;
  }

  function showError(el, message) {
    el.textContent = message || "";
    el.hidden = !message;
  }

  function setBusy(btn, busy, label) {
    if (!btn.dataset.label) btn.dataset.label = btn.textContent;
    btn.disabled = busy;
    btn.textContent = busy ? label || "Working…" : btn.dataset.label;
  }

  async function api(method, path, body) {
    const opts = {
      method,
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const raw = await res.text();
    let data = null;
    if (raw) {
      try {
        data = JSON.parse(raw);
      } catch (err) {
        data = null;
      }
    }
    if (!res.ok) {
      const msg = (data && (data.message || data.error)) || "request failed (HTTP " + res.status + ")";
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function setUser(username) {
    state.username = username || "";
    $("top-username").textContent = username || "";
    $("top-user").hidden = !username;
  }

  function zeroVaultKey() {
    if (state.vaultKey) window.HLKO_Crypto.zero(state.vaultKey);
    state.vaultKey = null;
  }

  function clearLocalSecrets() {
    zeroVaultKey();
    state.password = null;
    state.wrapped = null;
    state.servers = [];
    state.currentSecret = "";
    $("totp-qr").removeAttribute("src");
    $("totp-secret").textContent = "";
    $("totp-secret").removeAttribute("data-secret");
    const codes = $("backup-codes");
    while (codes.firstChild) codes.removeChild(codes.firstChild);
    $("servers-list").replaceChildren();
    $("unlock-password").value = "";
    $("login-password").value = "";
    $("setup-password").value = "";
    $("setup-confirm").value = "";
    $("totp-setup-code").value = "";
    $("totp-login-code").value = "";
    $("pending-setup-password").value = "";
  }

  function showLoggedOut(view) {
    zeroVaultKey();
    state.password = null;
    state.wrapped = null;
    setUser("");
    showView(view || "login-view");
  }

  function groupSecret(secret) {
    return (secret.match(/.{1,4}/g) || []).join(" ");
  }

  // ---- account setup / login ----

  function startTotpSetup(setup) {
    let secret = "";
    try {
      secret = new URL(setup.totpURI).searchParams.get("secret") || "";
    } catch (err) {
      secret = "";
    }
    state.currentSecret = secret;
    const img = $("totp-qr");
    if (setup.qrDataURL) {
      img.src = setup.qrDataURL;
      img.hidden = false;
    } else {
      img.removeAttribute("src");
      img.hidden = true;
    }
    const secretEl = $("totp-secret");
    secretEl.textContent = groupSecret(secret);
    secretEl.dataset.secret = secret;

    const list = $("backup-codes");
    list.replaceChildren();
    for (const code of setup.backupCodes || []) {
      const li = document.createElement("li");
      li.textContent = code;
      list.appendChild(li);
    }
    showError($("totp-setup-error"), "");
    $("totp-setup-code").value = "";
    showView("totp-setup-view");
    $("totp-setup-code").focus();
  }

  async function beginAuthenticatorSetup(password) {
    state.password = password;
    return api("POST", "/api/auth/two-factor/enable", { password, issuer: "HLKO" });
  }

  function showSetup() {
    clearLocalSecrets();
    setUser("");
    showError($("setup-error"), "");
    showView("setup-view");
    $("setup-username").focus();
  }

  function showLogin() {
    showError($("login-error"), "");
    showView("login-view");
    $("login-username").focus();
  }

  // ---- dashboard ----

  function setVaultStatus(message, isError) {
    const el = $("vault-status");
    el.textContent = message || "";
    el.hidden = !message;
    el.classList.toggle("error", !!isError);
    el.classList.toggle("notice", !isError);
  }

  function showUnlockForm(message) {
    $("vault-unlock").hidden = false;
    $("lock-btn").hidden = true;
    $("unlock-btn").disabled = false;
    $("unlock-btn").textContent = "Unlock";
    showError($("unlock-error"), message || "");
  }

  function hideUnlockForm() {
    $("vault-unlock").hidden = true;
    $("lock-btn").hidden = false;
    showError($("unlock-error"), "");
  }

  async function unlockWithPassword(password, automatic) {
    if (!state.wrapped) return;
    const btn = $("unlock-btn");
    btn.disabled = true;
    btn.textContent = "Unlocking…";
    showError($("unlock-error"), "");
    try {
      const key = await window.HLKO_Crypto.unwrapVault(password, state.wrapped);
      zeroVaultKey();
      state.vaultKey = key;
      state.password = null;
      hideUnlockForm();
      setVaultStatus("Vault unlocked. Secrets are decrypted only in this browser tab.", false);
      renderServers();
    } catch (err) {
      state.password = null;
      showUnlockForm(err && err.message ? err.message : "could not unlock the vault");
      if (!automatic) $("unlock-password").focus();
    } finally {
      btn.disabled = false;
      btn.textContent = "Unlock";
    }
  }

  function lockVault() {
    zeroVaultKey();
    setVaultStatus("", false);
    showUnlockForm("");
    renderServers();
  }

  async function unlockFormSubmit(event) {
    event.preventDefault();
    const pw = $("unlock-password").value;
    $("unlock-password").value = "";
    if (!pw) return;
    await unlockWithPassword(pw, false);
  }

  function metaRow(dl, label, value) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    dl.append(dt, dd);
  }

  function renderServers() {
    const list = $("servers-list");
    list.replaceChildren();
    const hasVault = !!state.wrapped;

    if (state.servers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = hasVault
        ? "No servers saved yet. Add servers from the TUI launcher (Add Server → sign in), then refresh this page."
        : "No credential vault yet. Log in from the TUI launcher to create it and add servers, then refresh this page.";
      list.appendChild(empty);
      return;
    }

    for (const srv of state.servers) {
      const card = document.createElement("article");
      card.className = "server";

      const head = document.createElement("div");
      head.className = "server-head";

      const title = document.createElement("div");
      const name = document.createElement("div");
      name.className = "server-name";
      name.textContent = srv.name;
      const target = document.createElement("div");
      target.className = "server-target";
      target.textContent = srv.username + "@" + srv.host + ":" + srv.port;
      title.append(name, target);

      const revealBtn = document.createElement("button");
      revealBtn.type = "button";
      revealBtn.className = "btn ghost small";
      revealBtn.textContent = state.vaultKey ? "Reveal secret" : "Unlock to reveal";
      head.append(title, revealBtn);

      const meta = document.createElement("dl");
      meta.className = "server-meta";
      metaRow(meta, "Auth", srv.auth === "key" ? "private key" : "password");
      metaRow(meta, "Fingerprint", srv.fingerprint || "not trusted yet");
      metaRow(meta, "Record ID", srv.id);

      const secretWrap = document.createElement("div");
      secretWrap.className = "server-secret";
      secretWrap.hidden = true;
      const pre = document.createElement("pre");
      pre.className = "secret-box";
      const actions = document.createElement("div");
      actions.className = "secret-actions";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn ghost small";
      copyBtn.textContent = "Copy";
      const hideBtn = document.createElement("button");
      hideBtn.type = "button";
      hideBtn.className = "btn ghost small";
      hideBtn.textContent = "Hide";
      actions.append(copyBtn, hideBtn);
      secretWrap.append(pre, actions);

      revealBtn.addEventListener("click", async () => {
        if (!state.vaultKey) {
          $("unlock-password").focus();
          return;
        }
        revealBtn.disabled = true;
        secretWrap.hidden = false;
        pre.textContent = "Decrypting…";
        try {
          const plain = await window.HLKO_Crypto.decryptSecret(state.vaultKey, srv.secretEnc, srv.id);
          pre.textContent = plain;
        } catch (err) {
          pre.textContent = "Could not decrypt: " + (err && err.message ? err.message : "unknown error");
        } finally {
          revealBtn.disabled = false;
        }
      });

      hideBtn.addEventListener("click", () => {
        pre.textContent = "";
        secretWrap.hidden = true;
      });

      copyBtn.addEventListener("click", async () => {
        if (!pre.textContent) return;
        try {
          await navigator.clipboard.writeText(pre.textContent);
          copyBtn.textContent = "Copied";
        } catch (err) {
          copyBtn.textContent = "Copy failed";
        }
        window.setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 1500);
      });

      card.append(head, meta, secretWrap);
      list.appendChild(card);
    }
  }

  async function loadDashboard() {
    setVaultStatus("", false);
    $("servers-list").replaceChildren();
    $("lock-btn").hidden = true;
    $("vault-unlock").hidden = true;
    $("dash-sub").textContent = "Saved SSH servers from your account";

    let servers = [];
    try {
      const res = await api("GET", "/api/servers");
      servers = res.servers || [];
    } catch (err) {
      setVaultStatus("Could not load servers: " + err.message, true);
    }
    state.servers = servers;
    renderServers();

    let wrapped = null;
    try {
      const res = await api("GET", "/api/vault");
      wrapped = res.wrapped || null;
    } catch (err) {
      if (err.status === 404) {
        state.wrapped = null;
        state.password = null;
        setVaultStatus("No credential vault yet. Log in from the TUI launcher and add servers to create it.", false);
        renderServers();
        return;
      }
      state.password = null;
      setVaultStatus("Could not load the vault: " + err.message, true);
      renderServers();
      return;
    }
    state.wrapped = wrapped;
    if (!wrapped) {
      state.password = null;
      setVaultStatus("The account has no credential vault yet. Log in from the TUI launcher to create it.", false);
      renderServers();
      return;
    }
    renderServers();
    if (state.password) {
      const pw = state.password;
      await unlockWithPassword(pw, true);
    } else {
      showUnlockForm("");
    }
  }

  function enterDashboard() {
    if (state.username) setUser(state.username);
    showView("dashboard-view");
    loadDashboard();
  }

  // ---- boot and event wiring ----

  async function refreshSession() {
    let st;
    try {
      st = await api("GET", "/api/web/status");
    } catch (err) {
      showView("loading");
      const box = $("loading");
      box.replaceChildren();
      const p = document.createElement("p");
      p.className = "error";
      p.textContent = "Could not reach the server: " + err.message;
      box.appendChild(p);
      return;
    }
    if (!st.hasAccount) {
      showSetup();
      return;
    }
    if (st.signedIn) {
      setUser(st.username);
      if (st.totpPending) {
        showError($("pending-setup-error"), "");
        $("pending-setup-password").value = "";
        showView("pending-setup-view");
        $("pending-setup-password").focus();
        return;
      }
      enterDashboard();
      return;
    }
    setUser("");
    showLogin();
  }

  function wire() {
    $("setup-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const btn = event.submitter || $("setup-form").querySelector("button[type=submit]");
      showError($("setup-error"), "");
      const username = $("setup-username").value.trim();
      const password = $("setup-password").value;
      const confirm = $("setup-confirm").value;
      if (password !== confirm) {
        showError($("setup-error"), "The passwords do not match.");
        return;
      }
      state.username = username;
      setBusy(btn, true, "Creating…");
      let signedUp = false;
      try {
        await api("POST", "/api/auth/sign-up/email", {
          username,
          email: username.toLowerCase() + "@users.fc-launcher.invalid",
          name: username,
          password,
        });
        signedUp = true;
        const setup = await beginAuthenticatorSetup(password);
        $("setup-username").value = "";
        $("setup-password").value = "";
        $("setup-confirm").value = "";
        startTotpSetup(setup);
      } catch (err) {
        state.password = null;
        if (signedUp) {
          // The account exists; let the user retry enabling the authenticator.
          $("pending-setup-password").value = "";
          showError($("pending-setup-error"), err.message);
          showView("pending-setup-view");
        } else {
          showError($("setup-error"), err.message);
        }
      } finally {
        setBusy(btn, false);
      }
    });

    $("pending-setup-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const btn = event.submitter || $("pending-setup-form").querySelector("button[type=submit]");
      showError($("pending-setup-error"), "");
      const password = $("pending-setup-password").value;
      setBusy(btn, true, "Preparing…");
      try {
        const setup = await beginAuthenticatorSetup(password);
        $("pending-setup-password").value = "";
        startTotpSetup(setup);
      } catch (err) {
        state.password = null;
        showError($("pending-setup-error"), err.message);
      } finally {
        setBusy(btn, false);
      }
    });

    $("totp-setup-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const btn = event.submitter || $("totp-setup-form").querySelector("button[type=submit]");
      showError($("totp-setup-error"), "");
      const code = $("totp-setup-code").value.trim();
      setBusy(btn, true, "Verifying…");
      try {
        await api("POST", "/api/auth/two-factor/verify-totp", { code, trustDevice: false });
        state.currentSecret = "";
        $("totp-secret").textContent = "";
        $("totp-secret").removeAttribute("data-secret");
        $("totp-qr").removeAttribute("src");
        const codes = $("backup-codes");
        while (codes.firstChild) codes.removeChild(codes.firstChild);
        enterDashboard();
      } catch (err) {
        showError($("totp-setup-error"), err.message);
      } finally {
        setBusy(btn, false);
      }
    });

    $("copy-secret-btn").addEventListener("click", async () => {
      const btn = $("copy-secret-btn");
      const secret = $("totp-secret").dataset.secret || "";
      if (!secret) return;
      try {
        await navigator.clipboard.writeText(secret);
        btn.textContent = "Copied";
      } catch (err) {
        btn.textContent = "Copy failed";
      }
      window.setTimeout(() => {
        btn.textContent = "Copy";
      }, 1500);
    });

    $("login-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const btn = event.submitter || $("login-form").querySelector("button[type=submit]");
      showError($("login-error"), "");
      const username = $("login-username").value.trim();
      const password = $("login-password").value;
      setBusy(btn, true, "Signing in…");
      try {
        const res = await api("POST", "/api/auth/sign-in/username", { username, password });
        $("login-password").value = "";
        state.username = (res && res.user && res.user.username) || username;
        if (res && res.twoFactorRedirect) {
          state.password = password;
          showError($("totp-login-error"), "");
          $("totp-login-code").value = "";
          showView("totp-login-view");
          $("totp-login-code").focus();
        } else {
          // Authenticator setup was never finished; finish it now.
          try {
            const setup = await beginAuthenticatorSetup(password);
            startTotpSetup(setup);
          } catch (err) {
            state.password = null;
            showError($("login-error"), err.message);
          }
        }
      } catch (err) {
        state.password = null;
        showError($("login-error"), err.message);
      } finally {
        setBusy(btn, false);
      }
    });

    $("totp-login-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const btn = event.submitter || $("totp-login-form").querySelector("button[type=submit]");
      showError($("totp-login-error"), "");
      const code = $("totp-login-code").value.trim();
      const path = code.includes("-") || code.length > 8
        ? "/api/auth/two-factor/verify-backup-code"
        : "/api/auth/two-factor/verify-totp";
      setBusy(btn, true, "Verifying…");
      try {
        await api("POST", path, { code, trustDevice: false });
        $("totp-login-code").value = "";
        enterDashboard();
      } catch (err) {
        showError($("totp-login-error"), err.message);
      } finally {
        setBusy(btn, false);
      }
    });

    $("totp-login-back").addEventListener("click", async () => {
      state.password = null;
      try {
        await api("POST", "/api/auth/sign-out", {});
      } catch (err) {
        // ignore; the local state is cleared either way
      }
      showLoggedOut("login-view");
      $("login-username").focus();
    });

    $("unlock-form").addEventListener("submit", unlockFormSubmit);
    $("lock-btn").addEventListener("click", lockVault);

    $("logout-btn").addEventListener("click", async () => {
      try {
        await api("POST", "/api/auth/sign-out", {});
      } catch (err) {
        // ignore; clear local state regardless
      }
      clearLocalSecrets();
      showLoggedOut("login-view");
      $("login-username").focus();
    });

    window.addEventListener("pagehide", clearLocalSecrets);
  }

  window.addEventListener("DOMContentLoaded", () => {
    wire();
    refreshSession();
  });
})();
