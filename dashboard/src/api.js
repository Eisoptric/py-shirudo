// Talking to the operator service.

// The admin token only lives in this tab's memory. Never put it in URLs or storage.
let token = "";

export function setToken(value) {
  token = value.trim();
}

export function apiFetch(path, options = {}) {
  if (!path.startsWith("/api/")) throw new Error("Expected a local API path");
  return fetch(path, {
    ...options, mode: "same-origin", redirect: "error", cache: "no-store",
    headers: { ...options.headers, Authorization: "Bearer " + token },
  });
}

export async function post(path, body) {
  const r = await apiFetch(path, {
    method: "POST",
    headers: { "X-Pyshirudo": "dashboard", "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  return r.json();
}

// "jinja2-ghsa-xxxx" -> "jinja2 · GHSA-xxxx"
export const short = (id) => id.replace(/^(.*?)-ghsa-/, "$1 · GHSA-");
