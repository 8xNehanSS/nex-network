// Bridge to the Go backend. In the desktop app Wails exposes the bound App
// as window.go.main.App; in web mode the same methods are served over HTTP.

const web = window.__NEX_WEB__;

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function bridge() {
  for (let i = 0; i < 200; i++) {
    const app = window.go && window.go.main && window.go.main.App;
    if (app) return app;
    await sleep(25);
  }
  throw new Error("The NexNetwork backend did not start. Restart the application.");
}

function asError(e) {
  if (e instanceof Error) return e;
  if (typeof e === "string") return new Error(e);
  return new Error((e && e.message) || String(e));
}

export async function call(name, ...args) {
  if (web) {
    const res = await fetch("/api/" + name, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Nex-Token": web.token },
      body: JSON.stringify(args),
    });
    if (!res.ok) throw new Error(`${name} failed: ${res.status} ${res.statusText}`);
    const body = await res.json();
    if (body.error) throw new Error(body.error);
    return body.result;
  }
  const app = await bridge();
  try {
    return await app[name](...args);
  } catch (e) {
    throw asError(e);
  }
}

export const api = new Proxy({}, { get: (_, name) => (...args) => call(name, ...args) });
export const isWeb = !!web;
