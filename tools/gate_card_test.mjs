// Exercise the shipped Web Crypto client against an independent Node peer.
import {spawn} from "node:child_process";
import {createInterface} from "node:readline";
import {strict as assert} from "node:assert";
import {readFileSync} from "node:fs";
import {createHmac, createCipheriv, createDecipheriv, randomBytes} from "node:crypto";

const source = readFileSync("ESPHome_Gate_Firmware/remote-key-access.js","utf8");
const {ownerKey, exchange} = Function(source.split("class GateAccess")[0] +
  "\nreturn {ownerKey,exchange}")();
const psk = "synthetic-test-psk";
const key = await ownerKey(psk);
assert.equal(key.extractable,false);
let nonce, previous, secret, tamper = false;

async function gate(packet) {
  if (packet === "challenge") {
    nonce = randomBytes(16);
    return {challenge: nonce.toString("hex")};
  }
  const msg = Buffer.from(packet,"hex");
  const iv = msg.subarray(0,12);
  const derive = label => createHmac("sha256",psk).update(label + "\0gate-ha\0")
    .update(nonce).update(iv).digest();
  const dec = createDecipheriv("aes-256-gcm",derive("RK-ACCESS-1"),iv);
  dec.setAuthTag(msg.subarray(-16));
  const data = Buffer.concat([dec.update(msg.subarray(12,-16)), dec.final()]);
  assert.equal(data.length,58);
  assert.equal(data[0],6);
  assert.equal(data[1],16);
  assert.equal(data.subarray(6,26).toString(),"Workshop".padEnd(20,"\0"));
  secret = data.subarray(26).toString();
  assert.match(secret,/^[a-f0-9]{32}$/);
  assert(!msg.includes(secret));
  const list = Buffer.alloc(405);
  list[0] = data.readUInt32LE(2) === 1337 ? 0 : 1;
  list.writeUInt32LE(1338,1);
  list[380] = 3;
  list.write("Workshop",381);
  const serverIV = randomBytes(12);
  const enc = createCipheriv("aes-256-gcm",derive("RK-ACCESS-1-REPLY"),serverIV);
  enc.setAAD(msg);
  const reply = Buffer.concat([serverIV, enc.update(list), enc.final(), enc.getAuthTag()]);
  previous = packet;
  if (tamper) reply[50] ^= 1;
  return {reply:reply.toString("hex")};
}
const send = (owner, revision) => exchange(gate,owner,revision,6,16,"Workshop");
const result = await send(key,1337);
assert.equal(result.credential,"RK16-" + secret);
assert.deepEqual(result.entries,[{slot:16,name:"Workshop",state:3}]);
assert.equal(result.revision,1338);
await gate("challenge");
await assert.rejects(gate(previous));
assert.equal((await send(key,1336)).credential,"");
await assert.rejects(send(await ownerKey("wrong"),1337));
tamper = true;
await assert.rejects(send(key,1337));
console.log("HA encrypted grant, snapshot, replay, stale edit, wrong key and tamper checks passed");

// Minimal DOM for testing user actions without a browser or a live controller.
class Element {
  children = [];
  attachShadow() { return new Element(); }
  append(el) { this.children.push(el); }
  set innerHTML(value) { this.children = []; }
  setAttribute() {}
  find(text) {
    if (this.textContent === text || this.placeholder === text) return this;
    return this.children.map(child => child.find(text)).find(Boolean);
  }
}
const doc = {createElement: () => new Element()};
const Card = Function("document","HTMLElement",source.split("if (!customElements")[0] +
  "\nreturn GateAccess")(doc,Element);
const card = new Card();
card.setConfig({});
card.hass = {user:{id:"a",is_admin:false}};
assert(!card.card.find("Unlock"));
card.hass = {user:{id:"b",is_admin:true}};
assert(card.card.find("Unlock"));
const show = () => { card.data = {...result,credential:""}; card.paint(); };
const click = label => card.card.find(label).onclick();
let params;
card.run = (...args) => { params = args; };
show();
click("Approve");
assert.deepEqual(params,[4,16]);
click("Revoke");
assert.deepEqual(params,[4,16]);
click("Revoke access");
assert.deepEqual(params,[5,16]);
click("Cancel");
click("Add device");
card.card.find("Device name").value = "workshop";
click("Generate active key");
assert.deepEqual(params,[5,16]);
card.card.find("Device name").value = "Alice";
click("Generate pending key");
assert.deepEqual(params,[6,1,"Alice"]);
card.data = result;
card.paint();
assert(card.card.find(result.credential));
click("Done");
assert(!card.data.credential);
card.lock();
assert(!card.card.find("Workshop"));
console.log("HA controls, admin guard, name validation, confirmation and locking passed");

// Optional host bridge compiles the production ESPHome handler and crypto.
if (process.argv[2]) {
  const bridge = spawn(process.argv[2], [], {stdio:["pipe","pipe","inherit"]});
  const lines = createInterface({input:bridge.stdout})[Symbol.asyncIterator]();
  let last, count;
  async function call(packet) {
    bridge.stdin.write(packet + "\n");
    const [name, value, n] = (await lines.next()).value.split(" ");
    count = Number(n);
    last = packet;
    return {[name]:value};
  }
  try {
    const key = await ownerKey("owner-test");
    let r = await exchange(call, key, 0);
    assert.equal(r.revision, 42);
    assert.equal(r.entries.length, 0);
    r = await exchange(call, key, 42, 6, 7, "Test watch");
    assert.match(r.credential, /^RK07-[a-f0-9]{32}$/);
    assert.equal(r.entries[0].state, 3);
    assert.equal((await call(last)).error, "rejected");
    assert.equal(count, 1);
    for (const [op, state] of [[4,1], [3,2], [4,1], [2,1], [5,0]]) {
      assert.equal((await exchange(call, key, 42, op, 7)).result, 1);
      r = await exchange(call, key, r.revision, op, 7, op === 2 ? "Renamed" : "");
      assert.equal(r.result, 0);
      assert.equal(r.entries[0]?.state ?? 0, state);
      if (op === 2) assert.equal(r.entries[0].name, "Renamed");
    }
    assert.equal(count, 6);
    await assert.rejects(exchange(call, await ownerKey("other"), 0));
    await assert.rejects(exchange(async packet => {
      if (packet !== "challenge") await call("wait");
      return call(packet);
    }, key, 0));
    assert.equal(count, 6);
    console.log("Dashboard and ESPHome action lifecycle, stale revision, replay, expiry and wrong owner passed");
  } finally { bridge.stdin.end(); }
}
