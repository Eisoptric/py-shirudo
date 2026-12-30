import test from "node:test";
import assert from "node:assert/strict";
import { post, failureText } from "../src/api.js";

const t = (key) => key === "busy" ? "Already pending" : key;
const reply = (status, data) => new Response(JSON.stringify(data), { status });

for (const [name, response, expected] of [
  ["session rejected", () => reply(401, { error: "not authorized" }), "request_unauthorized (HTTP 401)"],
  ["forbidden", () => reply(403, { error: "private" }), "request_forbidden (HTTP 403)"],
  ["malformed success", () => new Response("<html>private</html>"), "request_bad_reply"],
  ["non-JSON failure", () => new Response("private", { status: 503 }), "request_http (HTTP 503)"],
  ["empty object", () => reply(200, {}), "request_bad_reply"],
  ["failed response wins", () => reply(500, { ok: true }), "request_http (HTTP 500)"],
  ["server conflict", () => reply(409, { ok: false, reason: "busy" }), "Already pending (HTTP 409)"],
  ["known validation message", () => reply(400, { ok: false, message: "Missing field" }), "Missing field (HTTP 400)"],
  ["application error", () => reply(200, { ok: false, message: "Invalid" }), "Invalid"],
  ["lost connection", () => { throw new TypeError("private"); }, "request_unconfirmed"],
  ["timeout", () => { throw new DOMException("private", "TimeoutError"); }, "request_timeout"],
]) {
  test(name, async (ctx) => {
    const fetch = ctx.mock.method(globalThis, "fetch", response);
    const result = await post("/api/example");
    assert.equal(result.ok, false);
    assert.equal(failureText(t, result), expected);
    assert.equal(fetch.mock.callCount(), 1);
  });
}

test("success is preserved exactly once", async (ctx) => {
  const answer = {ok:true, result:42};
  const fetch = ctx.mock.method(globalThis, "fetch", () => reply(202, answer));
  assert.deepEqual(await post("/api/example"), answer);
  assert.equal(fetch.mock.callCount(), 1);
});
