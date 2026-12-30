// Talking to the operator service.

// Only the local dashboard routes use the browser's HttpOnly cookie.
// Passwords and session credentials never enter web storage or URLs.
export function apiFetch(path, options = {}) {
  if (!path.startsWith("/api/")) throw new Error("Expected a local API path");
  return fetch("/api/dashboard/" + path.slice(5), {
    ...options, mode: "same-origin", credentials: "same-origin", redirect: "error", cache: "no-store",
    headers: { ...options.headers, "X-Depend-Shirudo": "dashboard" },
  });
}

export async function loadSession(signal) {
  const response = await apiFetch("/api/state", { signal });
  if (response.status === 401) return null;
  if (!response.ok) throw new Error("Dashboard unavailable");
  return response.json();
}

// Do not retry a write when the reply is lost. The server may have applied it.
// Only an explicit ok:true on a successful response can indicate success.
export async function post(path, body) {
  const data = JSON.stringify(body || {});
  let response;
  try {
    response = await apiFetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: data,
    });
  } catch (error) {
    const timeout = error?.name === "TimeoutError" || error?.name === "AbortError";
    return { ok: false, issue: timeout ? "request_timeout" : "request_unconfirmed" };
  }
  const status = response.status;
  const fallback = { ok: false, status, issue: response.ok ? "request_bad_reply" : "request_http" };
  if (status === 401) return { ...fallback, issue: "request_unauthorized" };
  if (status === 403) return { ...fallback, issue: "request_forbidden" };
  // HTML error pages and arbitrary error bodies must not become dashboard text.
  let answer;
  try {
    answer = await response.json();
  } catch {
    return fallback;
  }
  if (!answer || typeof answer.ok !== "boolean") return fallback;
  if (answer.ok) return response.ok ? answer : fallback;
  return {
    ...fallback,
    message: typeof answer.message === "string" ? answer.message : "",
    reason: typeof answer.reason === "string" ? answer.reason : "",
    issue: response.ok ? "request_failed" : "request_http",
  };
}

export function failureText(t, answer) {
  const reason = answer.reason && !Object.hasOwn(Object.prototype, answer.reason) && t(answer.reason);
  const message = (reason && reason !== answer.reason ? reason : answer.message) || t(answer.issue || "request_failed");
  return answer.status >= 400 ? message + " (HTTP " + answer.status + ")" : message;
}

// "jinja2-ghsa-xxxx" -> "jinja2 · GHSA-xxxx"
export const short = (id) => id.replace(/^(.*?)-ghsa-/, "$1 · GHSA-");
