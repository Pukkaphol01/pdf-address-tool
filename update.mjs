// Downloads the public list and writes the addresses, encrypted, to data.js.
// Runs every day in GitHub Actions (.github/workflows/update.yml). Needs only Node.js.
// It can encrypt but not decrypt: public-key.json is here, the private key is only in the page
// behind the password. A problem stops the script before data.js is changed.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createHash, webcrypto as crypto } from "node:crypto";

const URL_XML = "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/SDN.XML";
const LABEL = "Digital Currency Address";
const PREFIX = "export const latest = ";
const file = (name) => new URL(name, import.meta.url);
const tag = (xml, name) => xml.match(new RegExp(`<${name}>([^<]*)</${name}>`))?.[1].trim() ?? "";

function readList(xml) {
  const records = xml.split("<sdnEntry>").length - 1;
  const expected = Number(tag(xml, "Record_Count"));
  if (!xml.trimEnd().endsWith("</sdnList>") || !records || records !== expected) {
    throw new Error(`Incomplete file: ${records} of ${expected} records`);
  }
  const date = tag(xml, "Publish_Date").replace(/^(\d\d)\/(\d\d)\/(\d{4})$/, "$3-$1-$2");
  if (!/^\d{4}-\d\d-\d\d$/.test(date)) throw new Error("No date: the format may have changed");

  const found = new Map();
  let entries = 0;
  for (const [item] of xml.matchAll(/<id>[\s\S]*?<\/id>/g)) {
    const kind = tag(item, "idType");
    if (!kind.startsWith(LABEL)) continue;
    entries++;
    const address = tag(item, "idNumber").replace(/\s/g, "");
    if (!/^[A-Za-z0-9:]+$/.test(address)) throw new Error("An address has an unknown format");
    if (!found.has(address)) found.set(address, new Set());
    found.get(address).add(kind.slice(LABEL.length).replace(/^[\s-]+/, ""));
  }
  // Every mention must have been read. An incomplete list must never look like a complete one.
  if (!entries || entries !== xml.split(LABEL).length - 1) throw new Error("Not every address could be read");
  return { date, rows: [...found].map(([address, names]) => [address, [...names].sort().join(", ")]) };
}

async function encrypt(rows) {
  const jwk = JSON.parse(readFileSync(file("public-key.json"), "utf8"));
  const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(rows)));
  const wrapped = await crypto.subtle.encrypt("RSA-OAEP", publicKey, await crypto.subtle.exportKey("raw", key));
  const text = (value) => Buffer.from(value).toString("base64");
  return { key: text(wrapped), iv: text(iv), data: text(data) };
}

async function download() {
  const response = await fetch(URL_XML, { signal: AbortSignal.timeout(180000) });
  if (!response.ok) throw new Error(`Download failed: HTTP ${response.status}`);
  return response.text();
}

const { date, rows } = readList(process.argv[2] ? readFileSync(process.argv[2], "utf8") : await download());
const old = existsSync(file("data.js"))
  ? JSON.parse(readFileSync(file("data.js"), "utf8").trim().slice(PREFIX.length, -1)) : null;
if (old && date < old.date) throw new Error(`The file of ${date} is older than the saved list of ${old.date}`);
// Such a large drop is more likely a broken file than a real decision.
if (old && rows.length < old.count * 0.8) throw new Error(`Only ${rows.length} of ${old.count} addresses are left: check by hand`);

const digest = createHash("sha256").update(rows.map((row) => row.join()).sort().join("\n")).digest("hex");
const changed = old?.digest !== digest;
const latest = {
  date,
  checked: new Date().toISOString(),
  count: rows.length,
  digest,
  // The list before the last change stays, so that the page can show what was added and removed.
  changed: changed ? date : old.changed,
  current: changed ? await encrypt(rows) : old.current,
  previous: changed ? old?.current ?? null : old.previous,
};
writeFileSync(file("data.js"), `${PREFIX}${JSON.stringify(latest)};\n`);
console.log(`List of ${date}: ${rows.length} addresses, changed: ${changed}`);
