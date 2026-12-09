/**
 * MeduWire Embeddable Website Channel Widget (<meduwire-channel>)
 * By Heretic City (Pixelwalkers LLC)
 *
 * Usage:
 *   <script src="https://meduwire.com/embed.js" data-room="town-square" data-mode="public"></script>
 * or:
 *   <meduwire-channel room="town-square" mode="public" tier="free" relay="wss://relay.meduwire.com"></meduwire-channel>
 */
(function () {
  const DEFAULT_RELAY = "wss://relay.meduwire.com";
  const DEFAULT_APP_URL = "https://meduwire.com/#download";

  function getOrCreateSessionId() {
    try {
      let id = sessionStorage.getItem("meduwire_embed_id");
      if (!id) {
        const bytes = new Uint8Array(6);
        crypto.getRandomValues(bytes);
        id = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
        sessionStorage.setItem("meduwire_embed_id", id);
      }
      return id;
    } catch (_) {
      return "guest";
    }
  }

  class MeduWireChannel extends HTMLElement {
    static get observedAttributes() {
      return ["room", "mode", "tier", "relay", "wasm-url", "coating", "thornkey-url", "sweepstakes-url", "gos-url"];
    }

    constructor() {
      super();
      this.attachShadow({ mode: "open" });
      this._client = null;
      this._roomIdHex = null;
      this._pollTimer = null;
      this._lastSentAt = 0;
      this._thornkey = null;
      this._thornkeyOpen = false;
      this._sessionId = getOrCreateSessionId();
      try {
        this._alias =
          sessionStorage.getItem("meduwire_embed_alias") ||
          `Guest-${this._sessionId.slice(0, 4)}`;
      } catch (_) {
        this._alias = `Guest-${this._sessionId.slice(0, 4)}`;
      }
    }

    connectedCallback() {
      this.render();
      this.bootWasmClient();
    }

    disconnectedCallback() {
      if (this._pollTimer) clearInterval(this._pollTimer);
    }

    get roomName() {
      return this.getAttribute("room") || "town-square";
    }
    get mode() {
      return (this.getAttribute("mode") || "public").toLowerCase();
    }
    get tier() {
      return (this.getAttribute("tier") || "free").toLowerCase();
    }
    get relayUrl() {
      return this.getAttribute("relay") || DEFAULT_RELAY;
    }
    get wasmUrl() {
      return this.getAttribute("wasm-url") || "";
    }
    get coating() {
      return (this.getAttribute("coating") || "").toLowerCase();
    }
    get thornkeyUrl() {
      return this.getAttribute("thornkey-url") || "./coatings/thornkey.js";
    }
    get sweepstakesUrl() {
      return this.getAttribute("sweepstakes-url") || "./coatings/sweepstakes.js";
    }
    get gosUrl() {
      return this.getAttribute("gos-url") || "./gos";
    }
    get thornkeyProvider() {
      return this._thornkey ? this._thornkey.provider : null;
    }

    render() {
      const modeBadge =
        this.mode === "gated"
          ? `Private / Token-Gated (${this.tier})`
          : "Public Signed Channel";

      this.shadowRoot.innerHTML = `
        <style>
          :host {
            display: block;
            font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
            color: #e6edf3;
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 10px;
            overflow: hidden;
            max-width: 460px;
          }
          .hdr {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 10px 14px;
            background: #161b22;
            border-bottom: 1px solid #30363d;
          }
          .title { font-weight: 700; font-size: 14px; }
          .sub { font-size: 11px; color: #8b949e; margin-top: 2px; }
          .badge {
            font-size: 11px;
            padding: 2px 8px;
            border-radius: 999px;
            background: ${this.mode === "gated" ? "#3b2300" : "#0e2f1d"};
            color: ${this.mode === "gated" ? "#f0a830" : "#3fb950"};
            border: 1px solid ${this.mode === "gated" ? "#6e4300" : "#1f6f3d"};
          }
          .log {
            height: 240px;
            overflow-y: auto;
            padding: 10px 14px;
            display: flex;
            flex-direction: column;
            gap: 8px;
            font-size: 13px;
          }
          .msg {
            background: #161b22;
            padding: 7px 10px;
            border-radius: 8px;
            border: 1px solid #21262d;
          }
          .msg.me { background: #1d3557; border-color: #2c4c7c; align-self: flex-end; }
          .meta { font-size: 10px; color: #8b949e; margin-bottom: 2px; display: flex; align-items: center; gap: 5px; }
          .src-badge {
            font-size: 9px;
            font-weight: 700;
            padding: 1px 5px;
            border-radius: 4px;
            text-transform: uppercase;
          }
          .src-app { background: #1b4332; color: #74c69d; border: 1px solid #2d6a4f; }
          .src-web { background: #21262d; color: #8b949e; border: 1px solid #30363d; }
          .alias-bar {
            display: flex;
            align-items: center;
            gap: 6px;
            padding: 6px 14px;
            background: #12171e;
            border-bottom: 1px solid #21262d;
            font-size: 11px;
            color: #8b949e;
          }
          .alias-bar input {
            padding: 3px 7px;
            font-size: 11px;
            max-width: 160px;
          }
          .compose {
            display: flex;
            gap: 6px;
            padding: 10px;
            border-top: 1px solid #30363d;
            background: #161b22;
          }
          input {
            flex: 1;
            background: #0d1117;
            color: #e6edf3;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 7px 10px;
            font-size: 13px;
          }
          button {
            background: #238636;
            color: #fff;
            border: none;
            border-radius: 6px;
            padding: 7px 12px;
            font-weight: 600;
            cursor: pointer;
          }
          .ftr {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 6px 14px;
            background: #0b0f14;
            border-top: 1px solid #21262d;
            font-size: 11px;
            color: #8b949e;
          }
          .handoff {
            color: #58a6ff;
            text-decoration: none;
            font-weight: 600;
          }
          .tk-bar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            padding: 6px 14px;
            background: #10151c;
            border-bottom: 1px solid #21262d;
            font-size: 11px;
          }
          .tk-btn-sm {
            background: #21262d;
            color: #e6edf3;
            border: 1px solid #30363d;
            padding: 4px 8px;
            font-size: 11px;
            border-radius: 6px;
            cursor: pointer;
          }
          .tk-btn-accent {
            background: #6e40c9;
            border-color: #8957e5;
          }
          .tk-slot {
            padding: 10px 14px;
            background: #0b0f14;
            border-bottom: 1px solid #30363d;
          }
          .hidden { display: none; }
        </style>
        <div class="hdr">
          <div>
            <div class="title"># ${this.escape(this.roomName)}</div>
            <div class="sub" id="status">Ephemeral session (${this._sessionId}) · Connecting...</div>
          </div>
          <span class="badge">${this.escape(modeBadge)}</span>
        </div>
        <div class="alias-bar">
          <span>Your name:</span>
          <input id="alias-input" type="text" value="${this.escape(this._alias)}" maxlength="28" />
        </div>
        <div class="tk-bar">
          <span id="tk-status">Coating: Guest (0x01)</span>
          <div style="display:flex;gap:6px;">
            <button type="button" class="tk-btn-sm" id="tk-toggle">ThornKey Wallet</button>
            <button type="button" class="tk-btn-sm hidden" id="gos-toggle">🎲 Game of Shai</button>
            <button type="button" class="tk-btn-sm tk-btn-accent hidden" id="tk-auth">Sign In (0x02)</button>
          </div>
        </div>
        <div class="tk-slot hidden" id="tk-slot"></div>
        <div class="tk-slot hidden" id="gos-slot"></div>
        <div class="log" id="log"></div>
        <div class="compose">
          <input id="input" type="text" placeholder="Message #${this.escape(this.roomName)} (PQ E2EE)..." />
          <button id="send">Send</button>
        </div>
        <div class="ftr">
          <span>Powered by MeduWire (Sender Keys E2EE)</span>
          <a class="handoff" id="handoff" href="${DEFAULT_APP_URL}" target="_blank" rel="noopener">
            Continue in MeduWire App →
          </a>
        </div>
      `;

      const aliasInput = this.shadowRoot.getElementById("alias-input");
      if (aliasInput) {
        aliasInput.addEventListener("input", () => {
          const v = (aliasInput.value || "").trim();
          this._alias = v || `Guest-${this._sessionId.slice(0, 4)}`;
          try {
            sessionStorage.setItem("meduwire_embed_alias", this._alias);
          } catch (_) {}
        });
      }
      const input = this.shadowRoot.getElementById("input");
      const sendBtn = this.shadowRoot.getElementById("send");
      const submit = () => {
        const text = (input.value || "").trim();
        if (!text) return;
        const now = Date.now();
        if (now - this._lastSentAt < 1200) {
          this.appendSystem("Slow down — spam cooldown (1.2s).");
          return;
        }
        this._lastSentAt = now;
        input.value = "";
        this.sendMessage(text);
      };
      sendBtn.addEventListener("click", submit);
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") submit();
      });

      const tkToggle = this.shadowRoot.getElementById("tk-toggle");
      const gosToggle = this.shadowRoot.getElementById("gos-toggle");
      const tkAuth = this.shadowRoot.getElementById("tk-auth");
      if (tkToggle) {
        tkToggle.addEventListener("click", () => this.toggleThornKey());
      }
      if (gosToggle) {
        gosToggle.addEventListener("click", () => this.toggleGameOfShai());
      }
      if (tkAuth) {
        tkAuth.addEventListener("click", () => this.authenticateWithThornKey());
      }
      if (this.coating === "thornkey") {
        this.ensureThornKeyMounted();
      }
    }

    async ensureThornKeyMounted() {
      if (this._thornkey) return this._thornkey;
      const tkStatus = this.shadowRoot.getElementById("tk-status");
      const tkSlot = this.shadowRoot.getElementById("tk-slot");
      const tkAuth = this.shadowRoot.getElementById("tk-auth");
      try {
        const tk = await import(this.thornkeyUrl);
        const storage = tk.createBrowserStorage();
        const backend = tk.createPureTsBackend();
        const vault = new tk.ThornKeyVault({ storage, backend });
        const signer = new tk.ThornKeySigner(vault);
        const widget = tk.mountThornKeyWidget(tkSlot, {
          vault,
          signer,
          networkLabel: "Starknet Mainnet",
        });
        const provider = tk.createMeduWireProvider(signer, {
          origin: window.location.origin,
          onApproval: widget.controller.onApproval,
        });
        this._thornkey = { tk, vault, signer, widget, provider };
        if (tkStatus) tkStatus.textContent = "Coating: meduwire-coating-thornkey";
        if (tkAuth) tkAuth.classList.remove("hidden");
        const gosToggle = this.shadowRoot.getElementById("gos-toggle");
        if (gosToggle) gosToggle.classList.remove("hidden");
        return this._thornkey;
      } catch (err) {
        if (tkStatus) tkStatus.textContent = `ThornKey load error: ${err}`;
        return null;
      }
    }

    async toggleThornKey() {
      const tkSlot = this.shadowRoot.getElementById("tk-slot");
      if (!tkSlot) return;
      this._thornkeyOpen = !this._thornkeyOpen;
      tkSlot.classList.toggle("hidden", !this._thornkeyOpen);
      if (this._thornkeyOpen) {
        await this.ensureThornKeyMounted();
      }
    }

    async toggleGameOfShai() {
      const gosSlot = this.shadowRoot.getElementById("gos-slot");
      if (!gosSlot) return;
      const show = gosSlot.classList.toggle("hidden") === false;
      if (show && !this._gosHandle) {
        const bundle = await this.ensureThornKeyMounted();
        const sw = await import(this.sweepstakesUrl);
        this._gosHandle = sw.mountGameOfShai(gosSlot, {
          provider: bundle ? bundle.provider : null,
          baseUrl: this.gosUrl,
        });
      }
    }

    async authenticateWithThornKey() {
      const tkStatus = this.shadowRoot.getElementById("tk-status");
      const statusEl = this.shadowRoot.getElementById("status");
      const bundle = await this.ensureThornKeyMounted();
      if (!bundle || !this._client) {
        this.appendSystem("Connect WASM relay & unlock ThornKey first.");
        return;
      }
      try {
        const address = await bundle.provider.getAddress();
        const nowSecs = Math.floor(Date.now() / 1000);
        const typedDataJson = this._client.prepare_starknet_auth_json(address, nowSecs);
        const typedData = JSON.parse(typedDataJson);
        const sig = await bundle.provider.signSnip12(typedData);
        this._client.complete_starknet_auth(JSON.stringify(sig));
        this._roomIdHex = null;
        this._client.connect(this.relayUrl);
        const short = `${address.slice(0, 8)}...${address.slice(-6)}`;
        if (tkStatus) tkStatus.textContent = `ThornKey 0x02: ${short}`;
        if (statusEl) statusEl.textContent = `Starknet ${short} · Connected (${this.relayUrl})`;
        this.appendSystem(`Authenticated 0x02 Starknet identity (${short}) via ThornKey.`);
      } catch (err) {
        this.appendSystem(`ThornKey auth failed: ${err}`);
      }
    }

    async bootWasmClient() {
      const statusEl = this.shadowRoot.getElementById("status");
      if (!this.wasmUrl) {
        statusEl.textContent = `Session ${this._sessionId} · Ready (attach wasm-url for live relay)`;
        return;
      }
      try {
        const wasm = await import(this.wasmUrl);
        if (wasm.default) await wasm.default();
        this._client = new wasm.WasmMeduWireClient(Math.floor(Date.now() / 1000));
        this._client.connect(this.relayUrl);
        statusEl.textContent = `Session ${this._sessionId} · Connected (${this.relayUrl})`;

        this._pollTimer = setInterval(() => {
          if (!this._client) return;
          while (true) {
            const raw = this._client.poll_event_json();
            if (!raw) break;
            const ev = JSON.parse(raw);
            if (ev.type === "connected" && !this._roomIdHex) {
              this._roomIdHex = this._client.join_room(
                this.roomName,
                this.tier,
                false,
                window.location.origin,
                null
              );
            } else if (ev.type === "room_message") {
              const label = ev.sender_alias || ev.sender_hex.slice(0, 10);
              this.appendMessage(label, ev.plaintext, false, ev.sender_source);
            } else if (ev.type === "error") {
              this.appendSystem(ev.message);
            }
          }
        }, 120);
      } catch (err) {
        statusEl.textContent = `WASM load error: ${err}`;
      }
    }

    sendMessage(text) {
      this.appendMessage(this._alias, text, true, "embed");
      if (this._client && this._roomIdHex) {
        try {
          if (this._client.send_room_text_with_meta) {
            this._client.send_room_text_with_meta(this._roomIdHex, this._alias, "embed", text);
          } else {
            this._client.send_room_text(this._roomIdHex, text);
          }
        } catch (err) {
          this.appendSystem(`Send failed: ${err}`);
        }
      }
    }

    appendMessage(sender, text, isMe, source) {
      const log = this.shadowRoot.getElementById("log");
      const div = document.createElement("div");
      div.className = isMe ? "msg me" : "msg";
      let badgeHtml = "";
      if (source === "desktop" || source === "cli" || source === "unity") {
        badgeHtml = `<span class="src-badge src-app">App · ${this.escape(source)}</span>`;
      } else if (source === "embed") {
        badgeHtml = `<span class="src-badge src-web">Web</span>`;
      }
      div.innerHTML = `<div class="meta">${badgeHtml}<span>${this.escape(sender)}</span></div><div>${this.escape(text)}</div>`;
      log.appendChild(div);
      log.scrollTop = log.scrollHeight;
    }

    appendSystem(text) {
      this.appendMessage("System", text, false);
    }

    escape(s) {
      return String(s)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }
  }

  if (!customElements.get("meduwire-channel")) {
    customElements.define("meduwire-channel", MeduWireChannel);
  }

  // Auto-mount if loaded via <script src=".../embed.js" data-room="...">
  const scriptEl = document.currentScript;
  if (scriptEl && scriptEl.dataset && scriptEl.dataset.room) {
    const mount = () => {
      const el = document.createElement("meduwire-channel");
      el.setAttribute("room", scriptEl.dataset.room);
      if (scriptEl.dataset.mode) el.setAttribute("mode", scriptEl.dataset.mode);
      if (scriptEl.dataset.tier) el.setAttribute("tier", scriptEl.dataset.tier);
      if (scriptEl.dataset.relay) el.setAttribute("relay", scriptEl.dataset.relay);
      if (scriptEl.dataset.wasmUrl) el.setAttribute("wasm-url", scriptEl.dataset.wasmUrl);
      if (scriptEl.dataset.coating) el.setAttribute("coating", scriptEl.dataset.coating);
      if (scriptEl.dataset.thornkeyUrl) el.setAttribute("thornkey-url", scriptEl.dataset.thornkeyUrl);
      scriptEl.parentNode.insertBefore(el, scriptEl.nextSibling);
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", mount);
    } else {
      mount();
    }
  }
})();
