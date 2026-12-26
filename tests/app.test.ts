import { createHash, randomBytes } from "node:crypto";
import { IncomingMessage, ServerResponse } from "node:http";
import { Socket } from "node:net";
import { describe, expect, it } from "vitest";
import { createAccountApp, type AccountApp, type Mailer } from "../src/app.js";
import type { IdentityProof, OAuthProvider, ProviderId } from "../src/providers.js";
import { ProviderError } from "../src/providers.js";
import { openDatabase } from "../src/schema.js";
import { adapter } from "../src/server.js";
import { DEFAULT_CLIENTS, readConfig } from "../src/config.js";
import { runCli } from "../src/cli.js";

const ORIGIN = "https://foss-earth.github.io";
const REDIRECT = "https://foss-earth.github.io/app/";

function proof(provider: ProviderId, code: string): IdentityProof {
  const table: Record<string, IdentityProof | "unverified"> = {
    ada: { provider, subject: `${provider}-ada`, email: "ada@example.com" },
    "ada-other": { provider, subject: `${provider}-ada-2`, email: "ada@example.com" },
    bea: { provider, subject: `${provider}-bea`, email: "bea@example.com" },
    unverified: "unverified",
  };
  const found = table[code];
  if (found === "unverified") throw new ProviderError("That account has no verified email we can use.");
  if (!found) throw new ProviderError("The sign-in provider refused the code.");
  return { ...found, provider };
}

function provider(id: ProviderId): OAuthProvider {
  return {
    id,
    authorizationUrl: state => `https://${id}.test/authorize?state=${encodeURIComponent(state)}`,
    exchange: async code => proof(id, code),
  };
}

function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

function cookie(response: Response, name: string): string {
  const found = response.headers.getSetCookie().find(item => item.startsWith(`${name}=`));
  if (!found) throw new Error(`No ${name} cookie.`);
  return decodeURIComponent(found.slice(name.length + 1).split(";")[0] ?? "");
}

function app(extra: {
  now?: () => Date;
  mail?: Mailer;
  upstream?: (url: string, init: RequestInit) => Promise<Response>;
  googleTilesKey?: string | null;
  rootsPerDay?: number;
  rootsFirstDay?: number;
} = {}): AccountApp {
  return createAccountApp({
    database: openDatabase(":memory:"),
    accountOrigin: "https://login.foss.earth",
    clients: DEFAULT_CLIENTS,
    providers: { google: provider("google"), github: provider("github"), microsoft: provider("microsoft") },
    googleTilesKey: extra.googleTilesKey === undefined ? "server-key" : extra.googleTilesKey,
    rootsPerDay: extra.rootsPerDay ?? 40,
    rootsFirstDay: extra.rootsFirstDay ?? 10,
    ...extra,
  });
}

async function signIn(service: AccountApp, code = "ada", id: ProviderId = "google"): Promise<{ access: string; refresh: string; accountId: string; session: string }> {
  const { verifier, challenge } = pkce();
  const state = "state-1";
  const start = await service.handle(new Request(`https://login.foss.earth/authorize?response_type=code&client_id=earth&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=${challenge}&code_challenge_method=S256&state=${state}`));
  expect(start.status).toBe(200);
  const login = cookie(start, "fe_login");
  const providerStart = await service.handle(new Request(`https://login.foss.earth/start/${id}?login=${login}`));
  const pending = new URL(providerStart.headers.get("location") ?? "").searchParams.get("state");
  const back = await service.handle(new Request(`https://login.foss.earth/callback/${id}?code=${code}&state=${pending}`));
  expect(back.status).toBe(302);
  const landed = new URL(back.headers.get("location") ?? "");
  expect(landed.searchParams.get("state")).toBe(state);
  const exchanged = await service.handle(new Request("https://login.foss.earth/token", {
    method: "POST",
    headers: { origin: ORIGIN, "content-type": "application/json" },
    body: JSON.stringify({ grant_type: "authorization_code", code: landed.searchParams.get("code"), redirect_uri: REDIRECT, client_id: "earth", code_verifier: verifier }),
  }));
  expect(exchanged.status).toBe(200);
  const body = await exchanged.json() as { accessToken: string; refreshToken: string; account: { id: string }; entitlements: string[] };
  expect(body.entitlements).toEqual(["google-3d-tiles"]);
  return { access: body.accessToken, refresh: body.refreshToken, accountId: body.account.id, session: cookie(back, "fe_session") };
}

describe("sign-in", () => {
  it("refuses an unregistered redirect before sending the person anywhere", async () => {
    const start = await app().handle(new Request("https://login.foss.earth/authorize?response_type=code&client_id=earth&redirect_uri=https://evil.example/app/&code_challenge=abc&code_challenge_method=S256&state=s"));
    expect(start.status).toBe(400);
    expect(start.headers.get("location")).toBeNull();
  });

  it("links a second verified provider to the same account and rejects an unverified one", async () => {
    const service = app();
    const first = await signIn(service, "ada", "google");
    const second = await signIn(service, "ada-other", "github");
    expect(second.accountId).toBe(first.accountId);
    const refused = await service.handle(new Request("https://login.foss.earth/authorize?response_type=code&client_id=earth&redirect_uri=" + encodeURIComponent(REDIRECT) + "&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=S256&state=s"));
    const login = cookie(refused, "fe_login");
    const pending = new URL((await service.handle(new Request(`https://login.foss.earth/start/github?login=${login}`))).headers.get("location") ?? "").searchParams.get("state");
    const back = await service.handle(new Request(`https://login.foss.earth/callback/github?code=unverified&state=${pending}`));
    expect(back.status).toBe(400);
    expect(await back.text()).toContain("no verified email");
  });

  it("rejects a reused code, a wrong verifier, and reuse of a rotated refresh token", async () => {
    const service = app();
    const { verifier, challenge } = pkce();
    const start = await service.handle(new Request(`https://login.foss.earth/authorize?response_type=code&client_id=earth&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=${challenge}&code_challenge_method=S256&state=s`));
    const login = cookie(start, "fe_login");
    const pending = new URL((await service.handle(new Request(`https://login.foss.earth/start/google?login=${login}`))).headers.get("location") ?? "").searchParams.get("state");
    const back = await service.handle(new Request(`https://login.foss.earth/callback/google?code=bea&state=${pending}`));
    const code = new URL(back.headers.get("location") ?? "").searchParams.get("code");
    const exchange = (verifierValue: string) => service.handle(new Request("https://login.foss.earth/token", {
      method: "POST", headers: { origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, client_id: "earth", code_verifier: verifierValue }),
    }));
    expect((await exchange("wrong-verifier")).status).toBe(400);
    const ok = await exchange(verifier);
    expect(ok.status).toBe(200);
    expect((await exchange(verifier)).status).toBe(400);
    const body = await ok.json() as { refreshToken: string };
    const refresh = (token: string) => service.handle(new Request("https://login.foss.earth/token", {
      method: "POST", headers: { origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "refresh_token", refresh_token: token, client_id: "earth" }),
    }));
    const rotated = await refresh(body.refreshToken);
    expect(rotated.status).toBe(200);
    const next = await rotated.json() as { refreshToken: string };
    expect((await refresh(body.refreshToken)).status).toBe(400);
    expect((await refresh(next.refreshToken)).status).toBe(400);
    const foreign = await service.handle(new Request("https://login.foss.earth/token", {
      method: "POST", headers: { origin: "https://evil.example", "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "refresh_token", refresh_token: next.refreshToken, client_id: "earth" }),
    }));
    expect(foreign.status).toBe(403);
  });

  it("signs the next app in from the cookie and signs every app out", async () => {
    const service = app();
    const first = await signIn(service);
    const { challenge } = pkce();
    const again = await service.handle(new Request(`https://login.foss.earth/authorize?response_type=code&client_id=tour&redirect_uri=${encodeURIComponent("https://umn-vr.github.io/tour/")}&code_challenge=${challenge}&code_challenge_method=S256&state=tour`, {
      headers: { cookie: `fe_session=${encodeURIComponent(first.session)}` },
    }));
    expect(again.status).toBe(302);
    expect(again.headers.get("location")).toContain("https://umn-vr.github.io/tour/");
    expect(await again.text()).not.toContain("Continue with");
    const out = await service.handle(new Request(`https://login.foss.earth/logout?client_id=earth&post_logout_redirect_uri=${encodeURIComponent(REDIRECT)}`, {
      headers: { cookie: `fe_session=${encodeURIComponent(first.session)}` },
    }));
    expect(out.status).toBe(302);
    expect(out.headers.get("location")).toBe(REDIRECT);
    const silent = await service.handle(new Request(`https://login.foss.earth/authorize?response_type=code&client_id=earth&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=${challenge}&code_challenge_method=S256&state=s`, {
      headers: { cookie: `fe_session=${encodeURIComponent(first.session)}` },
    }));
    expect(silent.status).toBe(200);
    expect(await silent.text()).toContain("Continue with Google");
  });

  it("sends one magic link and refuses the second use", async () => {
    const sent: { to: string; text: string }[] = [];
    const service = app({ mail: { async send(message) { sent.push(message); } } });
    const { challenge } = pkce();
    const start = await service.handle(new Request(`https://login.foss.earth/authorize?response_type=code&client_id=earth&redirect_uri=${encodeURIComponent(REDIRECT)}&code_challenge=${challenge}&code_challenge_method=S256&state=mail`));
    const posted = await service.handle(new Request("https://login.foss.earth/email/start", {
      method: "POST",
      headers: { cookie: `fe_login=${encodeURIComponent(cookie(start, "fe_login"))}`, "content-type": "application/x-www-form-urlencoded" },
      body: "email=Ada%40Example.com",
    }));
    expect(posted.status).toBe(302);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.to).toBe("ada@example.com");
    const link = sent[0]?.text.match(/https:\/\/login\.foss\.earth\/email\/verify\?token=[^\s]+/)?.[0];
    expect(link).toBeTruthy();
    const verified = await service.handle(new Request(link!));
    expect(verified.status).toBe(302);
    expect(new URL(verified.headers.get("location") ?? "").searchParams.get("state")).toBe("mail");
    expect((await service.handle(new Request(link!))).status).toBe(400);
  });
});

describe("hosted tiles", () => {
  it("consumes the prediction marker and rechecks current staff, client and limits before upstream", async () => {
    const database = openDatabase(":memory:");
    const calls: RequestInit[] = [];
    const options = { database, accountOrigin: "https://login.foss.earth", clients: DEFAULT_CLIENTS,
      providers: { google: provider("google") }, googleTilesKey: "test-key",
      upstream: async (_url: string, init: RequestInit) => { calls.push(init); return new Response("model"); } };
    const off = createAccountApp(options);
    const ada = await signIn(off);
    const bea = await signIn(off, "bea");
    const settings = { memoryBytes: 512, maxTileBytes: 512, maxEntries: 2, maxPending: 1, predictionSeconds: 1,
      maxPredictionMeters: 500, predictionRadiusMeters: 10, predictionErrorMeters: 4, maxPredictionBacklog: 3 };
    const enabled = (overrides: Record<string, number> = {}, client = "earth") => createAccountApp({ ...options,
      tileEvaluation: { developers: [], executives: [ada.accountId], clients: [client], settings: { ...settings, ...overrides } },
    });
    const service = enabled();
    const marker = "x-earth-tile-prediction";
    const base = "https://login.foss.earth/v1/3dtiles/";
    const mesh = base + "mesh.glb?session=test";
    const headers = { authorization: "Bearer " + ada.access, origin: ORIGIN };
    const predict = (instance: AccountApp, url = mesh, extra: Record<string, string> = {}, method = "GET") =>
      instance.handle(new Request(url, { method, headers: { ...headers, [marker]: "1", ...extra } }));
    const denied = async (result: Promise<Response>) => {
      const response = await result;
      expect(response.status).toBe(403);
      expect(response.headers.get("cache-control")).toContain("no-store");
      expect(response.headers.has("x-earth-tile-evaluation")).toBe(false);
    };
    const preflight = await off.handle(new Request(mesh, { method: "OPTIONS", headers: { origin: ORIGIN,
      "access-control-request-method": "GET", "access-control-request-headers": "authorization, " + marker } }));
    const ordinary = await off.handle(new Request(mesh, { method: "OPTIONS", headers: { origin: ORIGIN,
      "access-control-request-method": "GET", "access-control-request-headers": "authorization" } }));
    expect(ordinary.headers.get("access-control-allow-headers")).not.toContain(marker);
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-headers")).toContain(marker);
    await denied(predict(off));
    await denied(predict(enabled({}, "fly")));
    await denied(predict(service, mesh, { origin: "https://0sfs.github.io" }));
    await denied(predict(service, mesh, { authorization: "Bearer " + bea.access }));
    await denied(predict(service, mesh, { [marker]: "0" }));
    await denied(predict(service, mesh, {}, "HEAD"));
    await denied(predict(service, mesh, { range: "bytes=0-1" }));
    for (const suffix of ["root.json", "child.json", "mesh.glb?key=ignored", "../map.glb"]) {
      await denied(predict(service, base + suffix));
    }
    for (const field of Object.keys(settings)) await denied(predict(enabled({ [field]: 0 })));
    expect(calls).toHaveLength(0);

    expect((await off.handle(new Request(mesh, { headers }))).status).toBe(200);
    expect((await predict(enabled({ memoryBytes: 0, storageBytes: 512 }))).status).toBe(200);
    expect((await predict(service)).status).toBe(200);
    expect(calls).toHaveLength(3);
    for (const call of calls) expect(new Headers(call.headers).has(marker)).toBe(false);
    // The last successful request populated the normal child-token cache.
    expect(runCli(["account", "disable", "--email", "ada@example.com"], database, { log() {}, error() {} }, new Date())).toBe(0);
    await denied(predict(service));
    expect(calls).toHaveLength(3);
    database.close();
  });

  it("propagates cancellation to in-flight tile requests and skips requests already cancelled", async () => {
    const calls: RequestInit[] = [];
    const service = app({ upstream: async (_url, init) => {
      calls.push(init);
      return new Promise((_resolve, reject) => init.signal!.addEventListener("abort", () => reject(init.signal!.reason)));
    } });
    const signed = await signIn(service);
    const controller = new AbortController();
    const get = () => service.handle(new Request("https://login.foss.earth/v1/3dtiles/model.glb", {
      headers: { authorization: "Bearer " + signed.access, origin: ORIGIN }, signal: controller.signal,
    }));
    const pending = get();
    expect(calls[0]?.signal?.aborted).toBe(false);
    controller.abort();
    expect(calls[0]?.signal?.aborted).toBe(true);
    await pending;
    await get();
    expect(calls).toHaveLength(1);
  });

  it("cancels an upstream body stalled mid-read when the browser disconnects", async () => {
    let upstreamSignal: AbortSignal | undefined;
    let cancelled = false;
    const service = app({ upstream: async (_url, init) => {
      upstreamSignal = init.signal ?? undefined;
      return new Response(new ReadableStream({ cancel() { cancelled = true; } }));
    } });
    const signed = await signIn(service);
    const incoming = new IncomingMessage(new Socket());
    incoming.method = "GET";
    incoming.url = "/v1/3dtiles/model.glb";
    incoming.headers = { host: "login.foss.earth", authorization: "Bearer " + signed.access, origin: ORIGIN };
    const outgoing = new ServerResponse(incoming);
    adapter(service.handle)(incoming, outgoing);
    incoming.emit("end");
    await new Promise(resolve => setImmediate(resolve));
    expect(outgoing.headersSent).toBe(true);
    outgoing.emit("close");
    await new Promise(resolve => setImmediate(resolve));
    expect(upstreamSignal?.aborted).toBe(true);
    expect(cancelled).toBe(true);
    incoming.socket.destroy();
  });

  it("delivers experimental limits only to explicitly listed accounts on their own client and a fresh root", async () => {
    const database = openDatabase(":memory:");
    const options = { database, accountOrigin: "https://login.foss.earth", clients: DEFAULT_CLIENTS,
      providers: { google: provider("google") }, googleTilesKey: "test-key",
      upstream: async () => new Response("tile", { headers: {
        "x-earth-tile-evaluation": "untrusted", "cache-control": "max-age=60", age: "1", date: new Date().toUTCString(),
      } }) };
    const normal = createAccountApp(options);
    const ada = await signIn(normal);
    const bea = await signIn(normal, "bea");
    const get = (service: AccountApp, token: string, origin = ORIGIN, filename = "root.json") =>
      service.handle(new Request("https://login.foss.earth/v1/3dtiles/" + filename + "?dev=1", {
        headers: { origin, authorization: "Bearer " + token, "x-earth-tile-evaluation": "1" },
      }));
    const header = "x-earth-tile-evaluation";
    const settings = { memoryBytes: 1024, storageBytes: 8192, predictionSeconds: 1.25 };
    const internal = (overrides: Record<string, unknown> = {}) => createAccountApp({ ...options,
      tileEvaluation: readConfig({ TILE_EVALUATION: JSON.stringify({
        enabled: true, developers: [ada.accountId], executives: [], clients: ["earth"], settings, ...overrides,
      }) }).tileEvaluation,
    });
    expect((await get(normal, ada.access)).headers.has(header)).toBe(false);
    expect((await get(internal({ enabled: false }), ada.access)).headers.has(header)).toBe(false);
    expect((await get(internal(), bea.access)).headers.has(header)).toBe(false);
    expect((await get(internal({ clients: ["fly"] }), ada.access)).headers.has(header)).toBe(false);
    expect((await get(internal(), ada.access, "https://0sfs.github.io")).headers.has(header)).toBe(false);
    expect((await get(internal(), "invalid")).status).toBe(401);
    for (const instance of [internal(), internal({ developers: [], executives: [ada.accountId] })]) {
      const root = await get(instance, ada.access);
      expect(root.headers.get("cache-control")).toContain("no-store");
      expect(root.headers.get("access-control-expose-headers")).toContain(header);
      const grant = JSON.parse(root.headers.get(header)!);
      expect(grant).toEqual({ ...settings, expiresAt: expect.any(Number) });
      expect(grant.expiresAt).toBeGreaterThan(Date.now());
      const child = await get(instance, ada.access, ORIGIN, "model.glb");
      expect(child.headers.get("age")).toBe("1");
      expect(child.headers.has(header)).toBe(false);
    }
    expect(() => internal({ settings: { developers: ["forbidden"] } })).toThrow(/tile evaluation/i);
    expect(() => internal({ developers: "*" })).toThrow(/tile evaluation/i);
    for (const invalidSettings of [{ unknown: 1 }, { maxEntries: -1 }, { maxEntries: 1.5 }, { minSavingsPercent: 101 }, { maxGpuBytes: 1, targetGpuBytes: 2 }]) {
      expect(() => readConfig({ TILE_EVALUATION: JSON.stringify({ enabled: true, developers: [ada.accountId], executives: [], clients: ["earth"], settings: invalidSettings }) }))
        .toThrow(/tile evaluation/i);
    }
    database.close();
  });

  it("does not grant a missed or denied root, or grant an unlisted account", async () => {
    const database = openDatabase(":memory:");
    let status = 200;
    const base = { database, accountOrigin: "https://login.foss.earth", clients: DEFAULT_CLIENTS,
      providers: { google: provider("google") }, googleTilesKey: "test-key", rootsFirstDay: 1,
      upstream: async () => new Response("synthetic root", { status, headers: {
        "x-earth-tile-evaluation": "upstream must not grant", "cache-control": "max-age=60",
      } }) };
    const normal = createAccountApp(base);
    const evaluator = await signIn(normal);
    const unlisted = await signIn(normal, "bea");
    const settings = { memoryBytes: 256, storageBytes: 0, maxTileBytes: 256, maxEntries: 1, maxPending: 1 };
    const makeService = () => createAccountApp({ ...base,
      tileEvaluation: readConfig({ TILE_EVALUATION: JSON.stringify({ enabled: true, developers: [evaluator.accountId], executives: [], clients: ["earth"], settings }) }).tileEvaluation,
    });
    const grantService = makeService();
    const get = (service: AccountApp, token: string) => service.handle(new Request("https://login.foss.earth/v1/3dtiles/root.json", {
      headers: { origin: ORIGIN, authorization: `Bearer ${token}` },
    }));
    status = 503;
    const failed = await get(grantService, evaluator.access);
    expect(failed.status).toBe(503);
    expect(failed.headers.has("x-earth-tile-evaluation")).toBe(false);
    status = 200;
    const root = await get(grantService, evaluator.access);
    expect(root.status).toBe(200);
    expect(root.headers.has("x-earth-tile-evaluation")).toBe(true);
    const quota = await get(grantService, evaluator.access);
    expect(quota.status).toBe(402);
    expect(quota.headers.has("x-earth-tile-evaluation")).toBe(false);
    expect((await get(makeService(), unlisted.access)).headers.has("x-earth-tile-evaluation")).toBe(false);
    database.close();
  });

  it("does not expose freshness metadata when an upstream Vary is unsupported", async () => {
    const database = openDatabase(":memory:");
    const options = { database, accountOrigin: "https://login.foss.earth", clients: DEFAULT_CLIENTS,
      providers: { google: provider("google") }, googleTilesKey: "test-key",
      upstream: async () => new Response("synthetic tile", { headers: {
        "cache-control": "public, max-age=60", age: "0", date: new Date().toUTCString(), vary: "Authorization",
      } }) };
    const signed = await signIn(createAccountApp(options));
    const base = createAccountApp({ ...options,
      tileEvaluation: readConfig({ TILE_EVALUATION: JSON.stringify({ enabled: true, developers: [signed.accountId], executives: [], clients: ["earth"], settings: {} }) }).tileEvaluation,
    });
    const response = await base.handle(new Request("https://login.foss.earth/v1/3dtiles/mesh.glb", {
      headers: { origin: ORIGIN, authorization: `Bearer ${signed.access}` },
    }));
    expect(response.status).toBe(200);
    expect(response.headers.has("age")).toBe(false);
    expect(response.headers.has("date")).toBe(false);
    expect(response.headers.get("access-control-expose-headers")).toBeNull();
    database.close();
  });

  it("adds the server key, spends a root only on success, and stops at the budget", async () => {
    let clock = new Date("2026-10-27T15:00:00.000Z");
    const calls: string[] = [];
    const service = app({
      now: () => clock,
      rootsFirstDay: 2,
      rootsPerDay: 5,
      upstream: async url => {
        calls.push(url);
        if (url.includes("fail")) return new Response("no", { status: 503 });
        return new Response("tile", { status: 200, headers: { "content-type": "application/json", etag: "\"e\"", "cache-control": "private" } });
      },
    });
    const signed = await signIn(service);
    const { access } = signed;
    const get = (path: string, token = access, origin = ORIGIN) => service.handle(new Request(`https://login.foss.earth${path}`, {
      headers: { authorization: `Bearer ${token}`, origin },
    }));
    const other = await get("/v1/3dtiles/root.json", access, "https://evil.example");
    expect(other.status).toBe(403);
    expect(calls).toHaveLength(0);
    const outside = await get("/secret");
    expect(outside.status).toBe(404);
    expect(calls).toHaveLength(0);
    const failed = await get("/v1/3dtiles/root.json?session=abc&key=stolen&child=fail");
    expect(failed.status).toBe(503);
    expect(calls[0]).toContain("key=server-key");
    expect(calls[0]).not.toContain("stolen");
    expect(calls[0]).toContain("child=fail");
    const root = await get("/v1/3dtiles/root.json?session=abc&key=stolen");
    expect(root.status).toBe(200);
    expect(root.headers.get("cross-origin-resource-policy")).toBe("cross-origin");
    expect(root.headers.get("etag")).toBe("\"e\"");
    const child = await get("/v1/3dtiles/datasets/a/files/b.glb?session=abc");
    expect(child.status).toBe(200);
    const spent = calls.filter(url => url.includes("root.json") && !url.includes("child=fail"));
    expect(spent).toHaveLength(1);
    const second = await get("/v1/3dtiles/root.json");
    expect(second.status).toBe(200);
    expect((await get("/v1/3dtiles/root.json")).status).toBe(402);
    expect(calls.filter(url => url.includes("root.json"))).toHaveLength(3);
    clock = new Date("2026-10-28T15:00:01.000Z");
    const renewed = await service.handle(new Request("https://login.foss.earth/token", {
      method: "POST",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "refresh_token", refresh_token: signed.refresh, client_id: "earth" }),
    }));
    expect(renewed.status).toBe(200);
    const next = await renewed.json() as { accessToken: string };
    expect((await get("/v1/3dtiles/root.json", next.accessToken)).status).toBe(200);
  });

  it("stops a disabled account on the next root and on a mesh after the cache window", async () => {
    let clock = new Date("2026-10-27T15:00:00.000Z");
    const database = openDatabase(":memory:");
    const service = createAccountApp({
      database, accountOrigin: "https://login.foss.earth", clients: DEFAULT_CLIENTS,
      providers: { google: provider("google") }, googleTilesKey: "server-key", now: () => clock,
      upstream: async () => new Response("ok", { status: 200 }),
    });
    const signed = await signIn(service);
    const mesh = () => service.handle(new Request("https://login.foss.earth/v1/3dtiles/tile.glb", {
      headers: { authorization: `Bearer ${signed.access}`, origin: ORIGIN },
    }));
    expect((await mesh()).status).toBe(200);
    const logs: string[] = [];
    expect(runCli(["account", "disable", "--email", "ada@example.com"], database, { log: message => logs.push(message), error: message => logs.push(message) }, clock)).toBe(0);
    expect(logs.join(" ")).toContain("disabled");
    expect((await service.handle(new Request("https://login.foss.earth/v1/3dtiles/root.json", {
      headers: { authorization: `Bearer ${signed.access}`, origin: ORIGIN },
    }))).status).toBe(401);
    clock = new Date(clock.getTime() + 61_000);
    expect((await mesh()).status).toBe(401);
    expect(runCli(["account", "enable", "--email", "ada@example.com"], database, { log: () => {}, error: () => {} }, clock)).toBe(0);
    expect(runCli(["quota", "set", "--email", "ada@example.com", "--daily-roots", "3"], database, { log: message => logs.push(message), error: () => {} })).toBe(0);
    expect(logs.join(" ")).toContain("3 root requests");
  });
});
