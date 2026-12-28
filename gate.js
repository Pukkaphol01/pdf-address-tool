// The page itself is encrypted in payload.js. Without the password there is nothing to show.
import { payload } from "./payload.js";

const bytes = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const form = document.getElementById("gate");
const message = document.getElementById("gate-message");
const button = form.querySelector("button");

async function decrypt(password) {
  const raw = new TextEncoder().encode(password.normalize("NFC"));
  const base = await crypto.subtle.importKey("raw", raw, "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: bytes(payload.salt), iterations: payload.iterations },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(payload.iv) }, key, bytes(payload.data));
  return JSON.parse(new TextDecoder().decode(plain));
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  button.disabled = true;
  message.textContent = "";
  let page;
  try {
    page = await decrypt(document.getElementById("password").value.trim());
  } catch {
    message.textContent = "รหัสผ่านไม่ถูกต้อง";
    button.disabled = false;
    return;
  }
  document.getElementById("main").innerHTML = page.html;
  const url = URL.createObjectURL(new Blob([page.js], { type: "text/javascript" }));
  await import(url);
  URL.revokeObjectURL(url);
});
