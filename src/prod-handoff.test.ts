import express from "express";
import { NextRequest } from "next/server";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { signHandoff } from "./handoff.js";
import { mountEntraAuth } from "./mount.js";
import { handleCallback, handleHandoff, handleLogin } from "./next.js";
import { encryptState } from "./state.js";
import type { MsalLike } from "./types.js";

// `handoffSecret` is known to every preview pod, so these tests play an
// attacker who holds it and tries to log in on the prod pod.
const PREVIEW_SECRET = "preview-secret-0000000000000000000000000000000";
const PROD_SECRET = "prod-only-secret-11111111111111111111111111111";
const PROD = "foo.apps.gb.logiskbrist.no";
const ALIAS = "foo.apps.godtbrod.no";
const PREVIEW = "pr-1-foo.apps.gb.logiskbrist.no";
const PATHS = {
  login: "/api/auth/microsoft/login",
  callback: "/api/auth/microsoft/callback",
  handoff: "/api/auth/microsoft/handoff",
};

const msalClient: MsalLike = {
  async getAuthCodeUrl(i) {
    return `https://login.microsoftonline.com/x?state=${encodeURIComponent(i.state)}`;
  },
  async acquireTokenByCode() {
    return { idTokenClaims: { email: "real@godtbrod.no" }, accessToken: null };
  },
};

interface Extra {
  prodAuthOrigin?: string;
  prodAliases?: string[];
  prodHandoffSecret?: string;
}
type Send = (
  host: string,
  path: string,
  query: Record<string, string>,
) => Promise<{ status: number; location: string | null }>;

function base(extra: Extra) {
  return {
    tenantId: "t",
    clientId: "c",
    clientSecret: "s",
    redirectUri: `https://${PROD}${PATHS.callback}`,
    handoffSecret: PREVIEW_SECRET,
    msalClient,
    ...extra,
  };
}

function viaExpress(extra: Extra) {
  const onLogin = vi.fn(async () => "/in");
  const app = express();
  app.set("trust proxy", 1);
  mountEntraAuth(app, { ...base(extra), onLogin });
  const send: Send = async (host, path, query) => {
    const r = await request(app)
      .get(path)
      .query(query)
      .set("Host", host)
      .set("X-Forwarded-Proto", "https");
    return { status: r.status, location: r.headers.location ?? null };
  };
  return { onLogin, send };
}

function viaNext(extra: Extra) {
  const onLogin = vi.fn(async () => "/in");
  const options = { ...base(extra), onLogin };
  const send: Send = async (host, path, query) => {
    const url = new URL(`https://${host}${path}`);
    for (const [k, v] of Object.entries(query)) url.searchParams.set(k, v);
    const req = new NextRequest(url, {
      headers: { host, "x-forwarded-host": host, "x-forwarded-proto": "https" },
    });
    const handler =
      path === PATHS.login
        ? handleLogin
        : path === PATHS.callback
          ? handleCallback
          : handleHandoff;
    const r = await handler(req, options);
    return { status: r.status, location: r.headers.get("location") };
  };
  return { onLogin, send };
}

function forge(targetHost: string, secret = PREVIEW_SECRET) {
  return signHandoff(
    {
      profile: {
        email: "victim@godtbrod.no",
        displayName: null,
        jobTitle: null,
        officeLocation: null,
        raw: {},
      },
      targetHost,
      returnTo: "/",
      ttlSeconds: 60,
    },
    secret,
  );
}

const alias = { prodAliases: [ALIAS], prodHandoffSecret: PROD_SECRET };

describe.each([
  ["express", viaExpress],
  ["next", viaNext],
])("handoff on prod pods — %s", (_name, make) => {
  it.each([
    ["the prod host", PROD, {}],
    ["the prod host, aliases configured", PROD, alias],
    ["the prod host, even if prodAuthOrigin is set by mistake", PROD, { prodAuthOrigin: `https://${PROD}` }],
    ["an unconfigured alias", ALIAS, {}],
    ["an alias without prodHandoffSecret", ALIAS, { prodAliases: [ALIAS] }],
    ["an alias whose prodHandoffSecret equals the preview secret", ALIAS, { prodAliases: [ALIAS], prodHandoffSecret: PREVIEW_SECRET }],
    ["a preview hostname sent to the prod pod", PREVIEW, alias],
  ])("404s a token forged with the preview secret on %s", async (_d, host, extra) => {
    const { onLogin, send } = make(extra);
    const r = await send(host, PATHS.handoff, { t: forge(host) });
    expect(r.status).toBe(404);
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("rejects a token forged with the preview secret on a configured alias", async () => {
    const { onLogin, send } = make(alias);
    const r = await send(ALIAS, PATHS.handoff, { t: forge(ALIAS) });
    expect(r.status).toBe(400);
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("refuses the prod host even for a token signed with the prod-only secret", async () => {
    const { onLogin, send } = make(alias);
    const r = await send(PROD, PATHS.handoff, { t: forge(PROD, PROD_SECRET) });
    expect(r.status).toBe(404);
    expect(onLogin).not.toHaveBeenCalled();
  });

  it("completes a login started on a configured alias", async () => {
    const { onLogin, send } = make(alias);
    const started = await send(PROD, PATHS.login, {
      target: `https://${ALIAS}`,
      returnTo: "/x",
    });
    const state = new URL(started.location!).searchParams.get("state")!;
    const back = new URL(
      (await send(PROD, PATHS.callback, { code: "c", state })).location!,
    );
    expect(back.host).toBe(ALIAS);
    const done = await send(ALIAS, PATHS.handoff, {
      t: back.searchParams.get("t")!,
    });
    expect(done.status).toBeGreaterThanOrEqual(300);
    expect(done.status).toBeLessThan(400);
    expect(onLogin).toHaveBeenCalledOnce();
  });

  it("fails before Microsoft login when the alias has no prod-only secret", async () => {
    const { send } = make({ prodAliases: [ALIAS] });
    const r = await send(PROD, PATHS.login, { target: `https://${ALIAS}` });
    expect(r.status).toBe(500);
  });

  it("does not sign a handoff for an alias without a prod-only secret", async () => {
    const { send } = make({ prodAliases: [ALIAS] });
    const state = encryptState(
      { csrf: "c", codeVerifier: "v", targetHost: ALIAS, returnTo: "/" },
      PREVIEW_SECRET,
    );
    const r = await send(PROD, PATHS.callback, { code: "c", state });
    expect(r.status).toBe(500);
    expect(r.location).toBeNull();
  });

  it("still accepts handoffs on a preview pod", async () => {
    const { onLogin, send } = make({ prodAuthOrigin: `https://${PROD}` });
    const r = await send(PREVIEW, PATHS.handoff, { t: forge(PREVIEW) });
    expect(r.status).toBeLessThan(400);
    expect(onLogin).toHaveBeenCalledOnce();
  });
});
