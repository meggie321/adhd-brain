const COOKIE = "adhd_session";
const ADMIN_COOKIE = "__Host-adhd_admin";
const SESSION_DAYS = 30;
const ADMIN_SESSION_SECONDS = 12 * 60 * 60;
// Cloudflare Workers Web Crypto rejects PBKDF2 counts above 100,000.
const PASSWORD_HASH_ITERATIONS = 100_000;
const encoder = new TextEncoder();

const OUTFITS = {
  "cao-guojiu-robe": 150, "cao-guojiu-hat": 50,
  "han-xiangzi-robe": 150, "han-xiangzi-hat": 50,
  "han-zhongli-robe": 150, "han-zhongli-hat": 50,
  "he-xiangu-robe": 150, "he-xiangu-hat": 50,
  "lan-caihe-robe": 150, "lan-caihe-hat": 50,
  "lu-dongbin-robe": 150, "lu-dongbin-hat": 50,
  "tie-guaili-robe": 150, "tie-guaili-hat": 50,
  "zhang-guolao-robe": 150, "zhang-guolao-hat": 50,
  "cao-guojiu-prop": 20,
  "han-xiangzi-prop": 20,
  "han-zhongli-prop": 20,
  "he-xiangu-prop": 20,
  "lan-caihe-prop": 20,
  "lu-dongbin-prop": 20,
  "tie-guaili-prop": 20,
  "zhang-guolao-prop": 20,
};

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(size = 32) {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(size)));
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: encoder.encode(salt), iterations: PASSWORD_HASH_ITERATIONS, hash: "SHA-256" }, key, 256);
  return bytesToHex(bits);
}

async function sha256(value) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}

async function adminSignature(expiresAt, secret) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return bytesToHex(await crypto.subtle.sign("HMAC", key, encoder.encode(String(expiresAt))));
}

async function isAdminSession(request, env) {
  if (!env.ADMIN_PIN) return false;
  const value = cookies(request)[ADMIN_COOKIE] || "";
  const [expiresAtText, signature] = value.split(".");
  const expiresAt = Number(expiresAtText);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Math.floor(Date.now() / 1000) || !signature) return false;
  return signature === await adminSignature(expiresAt, env.ADMIN_PIN);
}

function sameSecret(left, right) {
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i += 1) difference |= a[i] ^ b[i];
  return difference === 0;
}

function cookies(request) {
  return Object.fromEntries((request.headers.get("cookie") || "").split(";").map((part) => {
    const index = part.indexOf("=");
    return index < 0 ? ["", ""] : [part.slice(0, index).trim(), part.slice(index + 1).trim()];
  }));
}

async function signedIn(request, env) {
  const token = cookies(request)[COOKIE];
  if (!token) return null;
  const now = new Date().toISOString();
  const row = await env.DB.prepare(
    "SELECT u.username, u.age, u.wais, u.points, u.training_seconds, u.owned_outfits_json, u.equipped_outfit, u.equipped_hat, u.equipped_prop, u.avatar_gender FROM adhd_users u JOIN adhd_sessions s ON s.username = u.username WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256(token), now).first();
  if (!row) return null;
  await env.DB.prepare("UPDATE adhd_users SET last_seen_at = ? WHERE username = ?").bind(now, row.username).run();
  return row;
}

function publicUser(row) {
  return {
    name: row.username,
    age: row.age ?? "未填写",
    wais: row.wais ?? "未填写",
    gameTime: 0,
    analysis: null,
    points: row.points || 0,
    trainingSeconds: row.training_seconds || 0,
    ownedOutfits: row.owned_outfits_json ? JSON.parse(row.owned_outfits_json) : ["default"],
    equippedOutfit: row.equipped_outfit || "default",
    equippedRobe: row.equipped_outfit === "default" ? "" : (row.equipped_outfit || ""),
    equippedHat: row.equipped_hat || "",
    equippedProp: row.equipped_prop || "",
    avatarGender: row.avatar_gender || "female",
  };
}

async function requireUser(request, env) {
  const user = await signedIn(request, env);
  return user || json({ error: "请先登录" }, 401);
}

async function api(request, env) {
  if (!env.DB) return json({ error: "云端数据库尚未连接" }, 503);
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "GET" && path === "/api/me") {
    const row = await signedIn(request, env);
    return json({ user: row ? publicUser(row) : null });
  }
  if (request.method === "POST" && path === "/api/register") {
    let body;
    try { body = await request.json(); } catch { return json({ error: "请检查注册信息" }, 400); }
    const username = String(body.username || "").trim().normalize("NFC");
    const password = String(body.password || "");
    const passwordConfirm = String(body.passwordConfirm || "");
    if (username.length < 1 || username.length > 40 || password.length < 4 || password.length > 200) return json({ error: "用户名需 1–40 字，密码至少 4 位" }, 400);
    if (password !== passwordConfirm) return json({ error: "两次输入的通行密码不一致" }, 400);
    if (body.cloudConsent !== true) return json({ error: "请先确认云端资料说明" }, 400);
    const existing = await env.DB.prepare("SELECT username FROM adhd_users WHERE username = ? COLLATE NOCASE").bind(username).first();
    if (existing) return json({ error: "这个用户名已经注册，请直接登录" }, 409);
    const salt = randomHex(16);
    const passwordHash = await hashPassword(password, salt);
    const now = new Date().toISOString();
    try {
      await env.DB.prepare("INSERT INTO adhd_users (username, password_salt, password_hash, consent_at, created_at, updated_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(username, salt, passwordHash, now, now, now, now).run();
    } catch {
      return json({ error: "这个用户名已经注册，请直接登录" }, 409);
    }
    const row = { username };
    const token = randomHex(32);
    const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
    await env.DB.prepare("INSERT INTO adhd_sessions (token_hash, username, expires_at, created_at) VALUES (?, ?, ?, ?)")
      .bind(await sha256(token), row.username, expiresAt, now).run();
    const user = await env.DB.prepare("SELECT username, age, wais, points, training_seconds, owned_outfits_json, equipped_outfit, equipped_hat, equipped_prop, avatar_gender FROM adhd_users WHERE username = ?").bind(row.username).first();
    return json({ user: publicUser(user) }, 200, { "set-cookie": `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}` });
  }
  if (request.method === "POST" && path === "/api/login") {
    let body;
    try { body = await request.json(); } catch { return json({ error: "请检查输入内容" }, 400); }
    const username = String(body.username || "").trim().normalize("NFC");
    const password = String(body.password || "");
    if (username.length < 1 || username.length > 40 || password.length < 4 || password.length > 200) return json({ error: "用户名需 1–40 字，密码至少 4 位" }, 400);
    if (body.cloudConsent !== true) return json({ error: "请先确认云端资料说明" }, 400);
    const row = await env.DB.prepare("SELECT username, password_salt, password_hash FROM adhd_users WHERE username = ? COLLATE NOCASE").bind(username).first();
    if (!row) return json({ error: "这个用户名还没有注册，请先注册" }, 404);
    const now = new Date().toISOString();
    const candidate = await hashPassword(password, row.password_salt);
    if (candidate !== row.password_hash) return json({ error: "通行密码不对" }, 401);
    await env.DB.prepare("UPDATE adhd_users SET consent_at = ?, last_seen_at = ?, updated_at = ? WHERE username = ?").bind(now, now, now, row.username).run();
    const token = randomHex(32);
    const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
    await env.DB.prepare("INSERT INTO adhd_sessions (token_hash, username, expires_at, created_at) VALUES (?, ?, ?, ?)")
      .bind(await sha256(token), row.username, expiresAt, now).run();
    const user = await env.DB.prepare("SELECT username, age, wais, points, training_seconds, owned_outfits_json, equipped_outfit, equipped_hat, equipped_prop, avatar_gender FROM adhd_users WHERE username = ?").bind(row.username).first();
    return json({ user: publicUser(user) }, 200, { "set-cookie": `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DAYS * 86400}` });
  }
  if (request.method === "POST" && path === "/api/logout") {
    const token = cookies(request)[COOKIE];
    if (token) await env.DB.prepare("DELETE FROM adhd_sessions WHERE token_hash = ?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "set-cookie": `${COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0` });
  }
  if (path === "/api/profile" && request.method === "PUT") {
    const row = await signedIn(request, env);
    if (!row) return json({ error: "请先登录" }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "请检查资料" }, 400); }
    const age = body.age === "未填写" ? null : Number(body.age);
    const wais = body.wais === "未填写" ? null : Number(body.wais);
    if ((age !== null && (!Number.isInteger(age) || age < 2 || age > 120)) || (wais !== null && (!Number.isInteger(wais) || wais < 50 || wais > 150))) return json({ error: "年龄或韦氏分数超出可填写范围" }, 400);
    await env.DB.prepare("UPDATE adhd_users SET age = ?, wais = ?, updated_at = ?, last_seen_at = ? WHERE username = ?")
      .bind(age, wais, new Date().toISOString(), new Date().toISOString(), row.username).run();
    const updated = await env.DB.prepare("SELECT username, age, wais, points, training_seconds, owned_outfits_json, equipped_outfit, equipped_hat, equipped_prop, avatar_gender FROM adhd_users WHERE username = ?").bind(row.username).first();
    return json({ user: publicUser(updated) });
  }
  if (request.method === "POST" && path === "/api/avatar-gender") {
    const row = await signedIn(request, env);
    if (!row) return json({ error: "请先登录" }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "请选择角色性别" }, 400); }
    const gender = String(body.gender || "");
    if (gender !== "female" && gender !== "male") return json({ error: "请选择男生或女生形象" }, 400);
    await env.DB.prepare("UPDATE adhd_users SET avatar_gender = ?, updated_at = ? WHERE username = ?")
      .bind(gender, new Date().toISOString(), row.username).run();
    const updated = await env.DB.prepare("SELECT username, age, wais, points, training_seconds, owned_outfits_json, equipped_outfit, equipped_hat, equipped_prop, avatar_gender FROM adhd_users WHERE username = ?").bind(row.username).first();
    return json({ user: publicUser(updated) });
  }
  if (request.method === "POST" && path === "/api/presence") {
    const row = await signedIn(request, env);
    if (!row) return json({ error: "请先登录" }, 401);
    const now = new Date().toISOString();
    await env.DB.prepare("UPDATE adhd_users SET last_seen_at = ? WHERE username = ?").bind(now, row.username).run();
    return json({ ok: true });
  }
  if (request.method === "POST" && path === "/api/training-time") {
    const row = await signedIn(request, env);
    if (!row) return json({ error: "请先登录" }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "训练时间格式不正确" }, 400); }
    const eventId = String(body.eventId || "");
    const seconds = Number(body.seconds);
    if (!/^[a-zA-Z0-9_-]{16,80}$/.test(eventId) || !Number.isInteger(seconds) || seconds < 1 || seconds > 60) return json({ error: "训练时间格式不正确" }, 400);
    const now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare("INSERT OR IGNORE INTO adhd_training_events (event_id, username, seconds, created_at) VALUES (?, ?, ?, ?)").bind(eventId, row.username, seconds, now),
      env.DB.prepare("UPDATE adhd_users SET training_seconds = training_seconds + ?, points = CAST((training_seconds + ?) / 60 AS INTEGER) * 10, updated_at = ? WHERE username = ? AND EXISTS (SELECT 1 FROM adhd_training_events WHERE event_id = ? AND username = ? AND applied = 0)").bind(seconds, seconds, now, row.username, eventId, row.username),
      env.DB.prepare("UPDATE adhd_training_events SET applied = 1 WHERE event_id = ? AND username = ? AND applied = 0").bind(eventId, row.username),
    ]);
    const updated = await env.DB.prepare("SELECT username, age, wais, points, training_seconds, owned_outfits_json, equipped_outfit, equipped_hat, equipped_prop, avatar_gender FROM adhd_users WHERE username = ?").bind(row.username).first();
    return json({ user: publicUser(updated) });
  }
  if (request.method === "POST" && path === "/api/store") {
    const row = await signedIn(request, env);
    if (!row) return json({ error: "请先登录" }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "商店操作格式不正确" }, 400); }
    const id = String(body.outfitId || "");
    if (!Object.hasOwn(OUTFITS, id)) return json({ error: "没有找到这件衣服" }, 404);
    const stored = await env.DB.prepare("SELECT points, owned_outfits_json, equipped_outfit, equipped_hat, equipped_prop FROM adhd_users WHERE username = ?").bind(row.username).first();
    let owned;
    try { owned = JSON.parse(stored.owned_outfits_json || '["default"]'); } catch { owned = ["default"]; }
    if (!owned.includes("default")) owned.unshift("default");
    const now = new Date().toISOString();
    if (body.action === "buy") {
      const price = OUTFITS[id];
      if (owned.includes(id)) return json({ error: "这件衣服已经买过了" }, 409);
      if (stored.points < price) return json({ error: "积分还不够，再训练一会儿吧" }, 400);
      const nextOwned = [...owned, id];
      const result = await env.DB.prepare("UPDATE adhd_users SET points = ?, owned_outfits_json = ?, updated_at = ? WHERE username = ? AND points = ? AND owned_outfits_json = ?")
        .bind(stored.points - price, JSON.stringify(nextOwned), now, row.username, stored.points, stored.owned_outfits_json).run();
      if (result.meta?.changes !== 1) return json({ error: "积分已变化，请刷新后再试" }, 409);
    } else if (body.action === "equip") {
      if (!owned.includes(id)) return json({ error: "先兑换这件衣服才能穿上" }, 400);
      const column = id.endsWith("-hat") ? "equipped_hat" : id.endsWith("-prop") ? "equipped_prop" : "equipped_outfit";
      const result = await env.DB.prepare(`UPDATE adhd_users SET ${column} = ?, updated_at = ? WHERE username = ? AND owned_outfits_json = ?`)
        .bind(id, now, row.username, stored.owned_outfits_json).run();
      if (result.meta?.changes !== 1) return json({ error: "衣柜已变化，请刷新后再试" }, 409);
    } else return json({ error: "商店操作不正确" }, 400);
    const updated = await env.DB.prepare("SELECT username, age, wais, points, training_seconds, owned_outfits_json, equipped_outfit, equipped_hat, equipped_prop, avatar_gender FROM adhd_users WHERE username = ?").bind(row.username).first();
    return json({ user: publicUser(updated) });
  }
  if (request.method === "POST" && path === "/api/admin/login") {
    if (!env.ADMIN_PIN) return json({ error: "管理员验证尚未配置" }, 503);
    let body;
    try { body = await request.json(); } catch { return json({ error: "请输入管理员密码" }, 400); }
    const pin = String(body.pin || "");
    if (!sameSecret(pin, env.ADMIN_PIN)) return json({ error: "管理员密码不对" }, 401);
    const expiresAt = Math.floor(Date.now() / 1000) + ADMIN_SESSION_SECONDS;
    const signature = await adminSignature(expiresAt, env.ADMIN_PIN);
    return json({ ok: true }, 200, { "set-cookie": `${ADMIN_COOKIE}=${expiresAt}.${signature}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${ADMIN_SESSION_SECONDS}` });
  }
  if (request.method === "GET" && path === "/api/admin/users") {
    if (!await isAdminSession(request, env)) return json({ error: "管理员身份验证未通过" }, 403);
    const cutoff = Date.now() - 90000;
    const { results = [] } = await env.DB.prepare("SELECT username, age, wais, created_at, last_seen_at FROM adhd_users ORDER BY updated_at DESC LIMIT 500").all();
    const hasTestAccount = results.some((user) => user.username.toLowerCase() === "meggie321");
    if (!hasTestAccount) results.unshift({ username: "meggie321", age: null, wais: null, created_at: null, last_seen_at: null, pending: true });
    return json({ users: results.map((user) => ({
      name: user.username,
      age: user.age ?? "未填写",
      wais: user.wais ?? "未填写",
      createdAt: user.created_at,
      pending: Boolean(user.pending),
      online: user.last_seen_at ? Date.parse(user.last_seen_at) >= cutoff : false,
      lastSeenAt: user.last_seen_at,
    })) });
  }
  return json({ error: "找不到这个接口" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try { return await api(request, env); }
      catch (error) {
        console.error("API request failed", request.method, url.pathname, error?.stack || String(error));
        return json({ error: "云端服务暂时无法完成请求，请稍后重试" }, 500);
      }
    }
    if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method not allowed", { status: 405 });
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response(request.method === "HEAD" ? null : env.APP_HTML, {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-cache" },
    });
  },
};
