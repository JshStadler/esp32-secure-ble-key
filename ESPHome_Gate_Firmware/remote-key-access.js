// Home Assistant dashboard module. No external resources or persistent secrets.
const utf8 = new TextEncoder();
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
const random = n => crypto.getRandomValues(new Uint8Array(n));
function decode(value, n) {
  if (typeof value !== "string" || value.length !== 2*n || !/^[0-9a-f]+$/.test(value))
    throw Error("Invalid gate response");
  return Uint8Array.from(value.match(/../g), b => parseInt(b, 16));
}

const ownerKey = psk => crypto.subtle.importKey("raw", utf8.encode(psk),
  { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

async function exchange(call, key, revision, op = 0, slot = 0, name = "") {
  const secret = op === 1 || op === 6 ? hex(random(16)) : "";
  const nonce = decode((await call("challenge")).challenge, 16);
  const iv = random(12);
  async function derive(reply) {
    const prefix = utf8.encode((reply ? "RK-ACCESS-1-REPLY" : "RK-ACCESS-1") + "\0gate-ha\0");
    const raw = await crypto.subtle.sign("HMAC", key, new Uint8Array([...prefix, ...nonce, ...iv]));
    return crypto.subtle.importKey("raw", raw, "AES-GCM", false, [reply ? "decrypt" : "encrypt"]);
  }
  const body = new Uint8Array(58);
  body.set([op, slot]);
  new DataView(body.buffer).setUint32(2, revision, true);
  body.set(utf8.encode(name), 6);
  body.set(utf8.encode(secret), 26);
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await derive(false), body);
  const packet = new Uint8Array([...iv, ...new Uint8Array(encrypted)]);
  const reply = decode((await call(hex(packet))).reply, 433);
  const list = new Uint8Array(await crypto.subtle.decrypt({
    name: "AES-GCM", iv: reply.slice(0, 12), additionalData: packet
  }, await derive(true), reply.slice(12)));
  const entries = [];
  for (let i = 0; i < 16; i++) {
    const pos = 5 + 25*i;
    if (list[pos]) entries.push({ slot: i+1, state: list[pos],
      name: new TextDecoder().decode(list.slice(pos+1, pos+21)).replace(/\0+$/, "") });
  }
  return { revision: new DataView(list.buffer).getUint32(1, true), entries, result: list[0],
    credential: secret && !list[0] ? "RK" + String(slot).padStart(2,"0") + "-" + secret : "" };
}

class GateAccess extends HTMLElement {
  constructor() {
    super();
    const root = this.attachShadow({mode: "closed"});
    this.card = document.createElement("ha-card");
    root.append(this.card);
    this.hide = () => { if (document.hidden) this.lock(); };
    this.epoch = 0;
  }

  setConfig(config) {
    this.service = config.service || "centurion_d5_evo_remote_access";
    if (!/^[a-z0-9_]+_remote_access$/.test(this.service)) throw Error("Invalid ESPHome action name");
    this.lock();
  }
  set hass(value) {
    const admin = value.user?.is_admin === true;
    const changed = this.ha?.user?.id !== value.user?.id || admin !== this.admin;
    this.ha = value;
    this.admin = admin;
    if (changed) this.lock();
  }
  getCardSize() { return 5; }
  connectedCallback() { document.addEventListener("visibilitychange", this.hide); this.paint(); }
  disconnectedCallback() { document.removeEventListener("visibilitychange", this.hide); this.lock(); }
  lock() {
    clearTimeout(this.timer);
    this.epoch++;
    this.key = this.data = this.edit = null;
    this.busy = false;
    this.paint();
  }
  async run(op = 0, slot = 0, name = "", password = "") {
    if (this.busy || !this.admin) return;
    const epoch = this.epoch;
    this.busy = true;
    this.edit = null;
    this.paint();
    clearTimeout(this.timer);
    this.timer = setTimeout(() => this.lock(), 180000);
    let problem = "Gate unavailable. Check the ESPHome action and connection.";
    const call = async packet => {
      if (epoch !== this.epoch) throw Error();
      const {response} = await this.ha.callWS({type:"call_service", domain:"esphome",
        service:this.service, service_data:{packet}, return_response:true});
      if (response?.error === "storage") problem = "Gate storage unavailable.";
      if (response?.error === "rejected") problem = "Check the owner key or try again after another editor finishes.";
      if (!response || response.error) throw Error();
      return response;
    };
    try {
      const key = this.key || await ownerKey(password);
      const data = await exchange(call, key, this.data?.revision || 0, op, slot, name);
      if (epoch !== this.epoch) return;
      this.key = key;
      this.data = data;
      this.busy = false;
      this.paint(["", "List changed. Review the refreshed list before trying again.",
        "The gate rejected that change.", "Storage failed. Check the list."][data.result]);
    } catch {
      if (epoch !== this.epoch) return;
      this.lock();
      this.paint(op ? "Change unconfirmed. Unlock and check the list. Revoke any new device whose key was lost." : problem);
    }
  }

  paint(message = "") {
    // Only static markup goes into innerHTML. Names and credentials use textContent.
    this.card.innerHTML = '<style>ha-card{display:block;padding:20px;color:var(--primary-text-color)}h2{font-size:21px;margin:0 0 8px}p{margin:6px 0 12px;color:var(--secondary-text-color)}section{border-top:1px solid var(--divider-color);padding:14px 0 4px;margin-top:12px}button,input{font:inherit;color:inherit;border:1px solid var(--divider-color);border-radius:12px;background:transparent;padding:10px 12px;margin:4px 6px 4px 0;min-height:42px;box-sizing:border-box}input,code{width:100%;display:block}button{cursor:pointer;color:var(--primary-color);font-weight:500}.main{background:var(--primary-color);color:var(--text-primary-color,white)}.warn{color:var(--error-color)}code{overflow-wrap:anywhere;padding:8px 0;user-select:all}strong{font-size:16px;overflow-wrap:anywhere}small{display:block;margin:4px 0;color:var(--secondary-text-color)}</style><h2>Gate access</h2>';
    let parent = this.card;
    const add = (tag, text, cls = "") => {
      const el = document.createElement(tag);
      el.textContent = text;
      el.className = cls;
      parent.append(el);
      return el;
    };
    const button = (label, fn, cls) => {
      const el = add("button", label, cls);
      el.type = "button";
      el.onclick = fn;
    };
    const field = (label, password = false) => {
      const el = add("input", "");
      el.type = password ? "password" : "text";
      el.placeholder = label;
      el.setAttribute("aria-label", label);
      el.autocomplete = "off";
      el.spellcheck = false;
      if (!password) el.maxLength = 20;
      return el;
    };
    if (!this.admin) { add("p","Home Assistant administrator required."); return; }
    if (!globalThis.crypto?.subtle) { add("p","Open Home Assistant over HTTPS to manage access."); return; }
    if (message) add("p", message, "warn").setAttribute("role","alert");
    if (this.busy) { add("p","Waiting for gate…"); return; }
    if (!this.data) {
      add("p","Unlock with your private gate owner key. Access locks after three minutes or when you leave.");
      const psk = field("Gate owner key", true);
      const unlock = () => {
        const value = psk.value;
        psk.value = "";
        if (value) this.run(0, 0, "", value);
      };
      psk.onkeydown = e => { if (e.key === "Enter") unlock(); };
      button("Unlock", unlock, "main");
      return;
    }
    button("Lock", () => this.lock());
    const {entries, credential} = this.data;
    if (credential) {
      parent = add("section","");
      add("strong","Save the press-only key now");
      add("p","Paste into Connect IQ or the phone’s gate key setting. Share privately. You cannot retrieve it later.");
      add("code",credential);
      button("Copy key", async e => {
        const el = e.currentTarget;
        try { await navigator.clipboard.writeText(credential); el.textContent = "Copied"; }
        catch { el.textContent = "Select and copy the text above"; }
      }, "main");
      button("Done", () => { this.data.credential = ""; this.paint(); });
      return;
    }
    const edit = (mode, entry) => { this.edit = mode ? {mode, entry} : null; this.paint(); };
    if (this.edit) {
      const {mode, entry} = this.edit;
      parent = add("section","");
      if (mode === "Revoke") {
        add("strong", "Revoke " + entry.name + "?");
        add("p","This permanently removes its key. Restoring access will require a new one.");
        button("Revoke access", () => this.run(5,entry.slot), "warn");
      } else {
        add("strong",mode === "Rename" ? "Rename " + entry.name : "Add a press-only device");
        const input = field("Device name");
        input.value = entry?.name || "";
        const hint = add("p","Use a unique name up to 20 characters.");
        const save = op => {
          const name = input.value.trim();
          if (!/^[ -~]{1,20}$/.test(name) || name.includes("|")) {
            hint.textContent = "Use printable English characters without a vertical bar."; return;
          }
          if (entries.some(e => e.slot !== entry?.slot && e.name.toLowerCase() === name.toLowerCase())) {
            hint.textContent = "This name is in use."; return;
          }
          let slot = entry?.slot || 1;
          if (!entry) while (entries.some(e => e.slot === slot)) slot++;
          this.run(op,slot,name);
        };
        if (entry) button("Save", () => save(2),"main");
        else {
          button("Generate active key", () => save(1),"main");
          button("Generate pending key", () => save(6));
        }
      }
      button("Cancel", () => edit(null));
      return;
    }
    button("Refresh", () => this.run());
    if (entries.length < 16) button("Add device", () => edit("Add"),"main");
    add("p",entries.length + " of 16 devices · Press only");
    for (const state of [3,1,2]) {
      const group = entries.filter(e => e.state === state);
      if (!group.length) continue;
      parent = this.card;
      add("h3",["","Active","Suspended","Pending approval"][state]);
      for (const e of group) {
        parent = this.card;
        parent = add("section","");
        add("strong",e.name);
        add("small","Key RK" + String(e.slot).padStart(2,"0"));
        button(["","Suspend","Resume","Approve"][state], () => this.run(state === 1 ? 3 : 4, e.slot));
        button("Rename", () => edit("Rename",e));
        button("Revoke", () => edit("Revoke",e),"warn");
      }
    }
  }
}
if (!customElements.get("remote-key-access")) customElements.define("remote-key-access", GateAccess);
