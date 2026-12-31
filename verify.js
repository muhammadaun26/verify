"use strict";

(function () {
  const TIMEOUT_MS = 15000;

  const FIELDS = [
    ["name", "Awarded to"],
    ["event", "Event"],
    ["type", "Certificate type"],
    ["date", "Event date"],
    ["venue", "Venue"],
    ["issuer", "Issued by"],
    ["issuedOn", "Issued on"],
    ["id", "Certificate ID"]
  ];

  const form = document.getElementById("form");
  const input = document.getElementById("code");
  const result = document.getElementById("result");
  const badge = document.getElementById("badge");
  const title = document.getElementById("result-title");
  const message = document.getElementById("result-message");
  const details = document.getElementById("details");
  const retry = document.getElementById("retry");

  let sequence = 0;
  let controller = null;

  function normalise(code) {
    return code.toUpperCase().replace(/[^A-Z0-9]/g, "");
  }

  function codeFromHash() {
    const match = /^#c=(.*)$/.exec(window.location.hash);
    if (!match) return "";
    try {
      return decodeURIComponent(match[1]).trim();
    } catch (e) {
      return match[1].trim();
    }
  }

  function show(state, badgeText, heading, text, record) {
    result.dataset.state = state;
    result.hidden = state === "idle";
    result.setAttribute("aria-busy", String(state === "loading"));
    badge.textContent = badgeText;
    title.textContent = heading;
    message.textContent = text;
    retry.hidden = state !== "error";

    const checked = document.getElementById("checked");
    checked.hidden = !record;
    checked.textContent = record ? "Checked on " + new Date().toLocaleString("en-GB",
      { dateStyle: "long", timeStyle: "short" }) : "";

    details.textContent = "";
    if (record) {
      for (const [key, label] of FIELDS) {
        const value = record[key];
        if (value === undefined || value === null || value === "") continue;
        const row = document.createElement("div");
        const term = document.createElement("dt");
        const definition = document.createElement("dd");
        term.textContent = label;
        definition.textContent = key === "issuedOn" ? longDate(value) : String(value);
        row.className = "field-" + key;
        row.append(term, definition);
        details.append(row);
      }
    }
    details.hidden = !record;
  }

  function longDate(value) {
    const date = new Date(value + "T00:00:00");
    return Number.isNaN(date.getTime()) ? String(value)
      : date.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
  }

  function showNotFound() {
    show("notfound", "Not found", "No certificate matches this code",
      "Check the code against the certificate and try again. If it still does not match, treat the certificate as unverified.");
  }

  function showError(text) {
    show("error", "Could not check", "Verification did not finish",
      text || "This does not mean the certificate is invalid. Check your internet connection and try again.");
  }

  function sha256(text) {
    return window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  }

  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function fromBase64(text) {
    return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  }

  async function decrypt(file, n) {
    const key = await window.crypto.subtle.importKey(
      "raw", await sha256("key:" + n), { name: "AES-GCM" }, false, ["decrypt"]);
    const plain = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(file.iv) }, key, fromBase64(file.data));
    return new TextDecoder().decode(plain);
  }

  async function lookup() {
    const current = ++sequence;
    if (controller) controller.abort();
    controller = null;

    const code = codeFromHash();
    input.value = code.toUpperCase();
    if (!code) {
      show("idle", "", "", "", null);
      return;
    }

    const n = normalise(code);
    if (!n) {
      showNotFound();
      return;
    }

    if (!window.crypto || !window.crypto.subtle) {
      showError("This browser cannot verify certificates here. Open this page over https in an up-to-date browser.");
      return;
    }

    show("loading", "Checking", "Looking up the certificate", "Please wait a moment.");

    const request = new AbortController();
    controller = request;
    const timer = window.setTimeout(() => request.abort(), TIMEOUT_MS);

    try {
      const id = toHex(await sha256("file:" + n)).slice(0, 32);
      if (current !== sequence) return;

      // "no-cache" revalidates with the server, so a revocation is picked up.
      const response = await fetch("records/" + id + ".json", {
        cache: "no-cache",
        signal: request.signal
      });
      if (current !== sequence) return;
      if (response.status === 404) {
        showNotFound();
        return;
      }
      if (!response.ok) throw new Error("HTTP " + response.status);

      const file = await response.json();
      if (current !== sequence) return;
      if (!file || file.v !== 1) throw new Error("Unsupported record");

      let text;
      try {
        text = await decrypt(file, n);
      } catch (e) {
        if (current === sequence) showNotFound();
        return;
      }
      if (current !== sequence) return;

      const record = JSON.parse(text);
      if (record.status === "valid") {
        show("valid", "Valid", "This certificate is genuine",
          "It was issued by the organiser and has not been revoked.", record);
      } else if (record.status === "revoked") {
        show("revoked", "Revoked", "This certificate has been revoked",
          "It was issued, but it is no longer valid.", record);
      } else {
        throw new Error("Unknown status");
      }
    } catch (e) {
      if (current === sequence) showError();
    } finally {
      window.clearTimeout(timer);
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const code = input.value.trim().toUpperCase();
    if (!normalise(code)) {
      input.setAttribute("aria-invalid", "true");
      input.focus();
      return;
    }
    input.removeAttribute("aria-invalid");
    input.blur();

    const hash = "#c=" + encodeURIComponent(code);
    // A changed hash triggers the lookup through "hashchange"; only an
    // unchanged one needs a direct call, so each submit looks up once.
    if (window.location.hash === hash) {
      lookup();
    } else {
      window.location.hash = hash;
    }
  });

  input.addEventListener("input", () => input.removeAttribute("aria-invalid"));
  retry.addEventListener("click", lookup);
  window.addEventListener("hashchange", lookup);
  lookup();
})();
