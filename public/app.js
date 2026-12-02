(() => {
  let adminJwt = sessionStorage.getItem("vault_admin_jwt") || "";

  const kdfMode = document.getElementById("kdfMode");
  const passphraseRow = document.getElementById("passphraseRow");
  const adminStatus = document.getElementById("adminStatus");
  const adminKeyInput = document.getElementById("adminKeyInput");
  const adminAuthBtn = document.getElementById("adminAuthBtn");

  function showToast(msg, isError) {
    const t = document.getElementById("toast");
    t.textContent = msg;
    t.className = isError ? "toast error" : "toast";
    setTimeout(() => { t.className = "toast hidden"; }, 3600);
  }

  function bytesToB64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64UrlToBytes(str) {
    const norm = str.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function appendRow(parent, title, right, sub) {
    const row = document.createElement("div");
    row.className = "row-item";
    const top = document.createElement("div");
    top.className = "row-top";
    const l = document.createElement("span");
    l.textContent = title;
    const r = document.createElement("span");
    r.textContent = right;
    top.appendChild(l);
    top.appendChild(r);
    row.appendChild(top);
    if (sub) {
      const s = document.createElement("div");
      s.className = "row-sub";
      s.textContent = sub;
      row.appendChild(s);
    }
    parent.appendChild(row);
  }

  async function derivePassphraseKey(passphrase, saltBytes) {
    const enc = new TextEncoder();
    const baseKey = await window.crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return window.crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: 310000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  function updateAdminBadge() {
    if (adminJwt) {
      adminStatus.textContent = "OPERATOR AUTHENTICATED";
      adminStatus.className = "pill pill-ready";
    } else {
      adminStatus.textContent = "VAULT OPERATOR LOCKED";
      adminStatus.className = "pill pill-locked";
    }
  }

  async function loadAuditMetadata() {
    if (!adminJwt) return;
    const hdrs = { Authorization: "Bearer " + adminJwt };
    try {
      const [bResp, aResp] = await Promise.all([
        fetch("/api/vault/bins", { headers: hdrs }),
        fetch("/api/vault/audit", { headers: hdrs }),
      ]);
      const bData = await bResp.json();
      const aData = await aResp.json();
      if (!bResp.ok || !aResp.ok) throw new Error(bData.error || aData.error || "Audit fetch failed");

      const bins = bData.bins || [];
      const events = aData.events || [];
      document.getElementById("kpiBins").textContent = String(bins.length);
      document.getElementById("kpiAudits").textContent = String(events.length);

      const binsBox = document.getElementById("vaultBinsList");
      clearEl(binsBox);
      if (bins.length === 0) {
        appendRow(binsBox, "No active encrypted blobs stored", "EMPTY", "Created or burned blobs clear cleanly.");
      } else {
        bins.forEach((b) => {
          appendRow(
            binsBox,
            b.title + " (" + b.id + ")",
            b.payload_bytes + "B • " + b.kdf_mode,
            "Lang=" + b.language + " | Reads=" + b.read_count + " | Burn=" + Boolean(b.burn_after_read)
          );
        });
      }

      const evBox = document.getElementById("vaultEventsList");
      clearEl(evBox);
      events.slice(0, 12).forEach((ev) => {
        appendRow(evBox, ev.action + " • " + (ev.bin_id || "system"), ev.actor, ev.detail + " • " + ev.created_at);
      });
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(tab.dataset.tab).classList.add("active");
    });
  });

  kdfMode.addEventListener("change", () => {
    passphraseRow.classList.toggle("hidden", kdfMode.value !== "pbkdf2-passphrase");
  });

  adminAuthBtn.addEventListener("click", async () => {
    const adminKey = adminKeyInput.value.trim();
    if (!adminKey) {
      showToast("Enter the Vault Admin Key", true);
      return;
    }
    try {
      const resp = await fetch("/api/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ adminKey }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Auth failed");
      adminJwt = data.token;
      sessionStorage.setItem("vault_admin_jwt", adminJwt);
      adminKeyInput.value = "";
      updateAdminBadge();
      showToast("Vault audit console unlocked", false);
      await loadAuditMetadata();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("encryptForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const plaintext = document.getElementById("plainInput").value;
    if (!plaintext) {
      showToast("Enter plaintext content before encrypting", true);
      return;
    }
    const mode = kdfMode.value;
    const title = document.getElementById("snippetTitle").value.trim() || "Encrypted Snippet";
    const language = document.getElementById("snippetLang").value;
    const burnAfterRead = document.getElementById("burnToggle").checked;
    const ttlSeconds = Number.parseInt(document.getElementById("ttlSelect").value, 10) || 86400;

    try {
      const ivBytes = window.crypto.getRandomValues(new Uint8Array(12));
      let cryptoKey;
      let saltStr = "";
      let keyFragment = "";

      if (mode === "pbkdf2-passphrase") {
        const pass = document.getElementById("encPassphrase").value;
        if (pass.length < 8) {
          throw new Error("PBKDF2 passphrase must be at least 8 characters");
        }
        const saltBytes = window.crypto.getRandomValues(new Uint8Array(16));
        saltStr = bytesToB64Url(saltBytes);
        cryptoKey = await derivePassphraseKey(pass, saltBytes);
      } else {
        cryptoKey = await window.crypto.subtle.generateKey(
          { name: "AES-GCM", length: 256 },
          true,
          ["encrypt", "decrypt"]
        );
        const rawKey = new Uint8Array(await window.crypto.subtle.exportKey("raw", cryptoKey));
        keyFragment = bytesToB64Url(rawKey);
      }

      const cipherBuf = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: ivBytes },
        cryptoKey,
        new TextEncoder().encode(plaintext)
      );

      const ciphertextB64 = bytesToB64Url(new Uint8Array(cipherBuf));
      const ivB64 = bytesToB64Url(ivBytes);

      const resp = await fetch("/api/bins", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title,
          language,
          ciphertext: ciphertextB64,
          iv: ivB64,
          salt: saltStr,
          kdfMode: mode,
          burnAfterRead,
          maxReads: burnAfterRead ? 1 : 0,
          ttlSeconds,
        }),
      });
      const created = await resp.json();
      if (!resp.ok) throw new Error(created.error || "Upload failed");

      const hashSuffix = keyFragment ? `#id=${created.id}&key=${keyFragment}` : `#id=${created.id}`;
      const shareUrl = `${window.location.origin}/${hashSuffix}`;
      document.getElementById("shareUrlOutput").value = shareUrl;
      document.getElementById("decUrlInput").value = shareUrl;
      document.getElementById("shareCipherPreview").textContent =
        `Stored Ciphertext Preview (Server Sees Only This): ${ciphertextB64.slice(0, 64)}... (${ciphertextB64.length} chars)`;
      document.getElementById("shareCard").classList.remove("hidden");
      showToast("Encrypted locally & stored ciphertext " + created.id, false);
      await loadAuditMetadata();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("openDecryptBtn").addEventListener("click", () => {
    document.querySelector("[data-tab='decryptPanel']").click();
  });

  async function decryptCurrentLink(rawInput, passphrase) {
    let binId = rawInput.trim();
    let keyStr = "";
    if (binId.includes("#")) {
      const frag = binId.split("#")[1] || "";
      const params = new URLSearchParams(frag);
      binId = params.get("id") || "";
      keyStr = params.get("key") || "";
    }
    if (!binId) throw new Error("Missing bin ID in link");

    const resp = await fetch(`/api/bins/${encodeURIComponent(binId)}`);
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Failed to fetch ciphertext");

    let cryptoKey;
    if (data.kdfMode === "pbkdf2-passphrase") {
      if (!passphrase) throw new Error("Enter the PBKDF2 passphrase to decrypt");
      cryptoKey = await derivePassphraseKey(passphrase, b64UrlToBytes(data.salt));
    } else {
      if (!keyStr) throw new Error("Missing URL #key fragment");
      cryptoKey = await window.crypto.subtle.importKey(
        "raw",
        b64UrlToBytes(keyStr),
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
      );
    }

    const plainBuf = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64UrlToBytes(data.iv) },
      cryptoKey,
      b64UrlToBytes(data.ciphertext)
    );

    const decoded = new TextDecoder().decode(plainBuf);
    document.getElementById("decTitle").textContent = `${data.title} (${data.language})`;
    const badge = document.getElementById("decStatusBadge");
    badge.textContent = data.burnedNow ? "BURNED ON SERVER" : `READ #${data.readCount}`;
    badge.className = "pill pill-ready";
    document.getElementById("decOutput").textContent = decoded;
    showToast(data.burnedNow ? "Decrypted & burned from server DB!" : "Decrypted locally via AES-GCM", false);
    await loadAuditMetadata();
  }

  document.getElementById("decryptForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await decryptCurrentLink(
        document.getElementById("decUrlInput").value,
        document.getElementById("decPassphrase").value
      );
    } catch (err) {
      document.getElementById("decStatusBadge").textContent = "FAILED";
      document.getElementById("decStatusBadge").className = "pill pill-locked";
      showToast(err.message, true);
    }
  });

  document.getElementById("refreshAuditBtn").addEventListener("click", loadAuditMetadata);
  updateAdminBadge();

  if (window.location.hash.includes("id=")) {
    document.getElementById("decUrlInput").value = window.location.href;
    document.querySelector("[data-tab='decryptPanel']").click();
  }
})();
