import { Database } from "bun:sqlite";
import { serve } from "bun";

const db = new Database("forum.sqlite");

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS boards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS board_moderators (
    board_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    PRIMARY KEY (board_id, username)
  );
  CREATE TABLE IF NOT EXISTS topics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    board_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    author TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    topic_id INTEGER NOT NULL,
    author TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS wiki_pages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT UNIQUE NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

interface Req extends Request {
  params?: Record<string, string>;
  clientIp?: string;
  anonymousCsrf?: string;
}
type Handler = (req: Req) => Response | Promise<Response>;

function safeDecode(v: string): string {
  try { return decodeURIComponent(v); } catch { return v; }
}

db.exec(`
  CREATE TABLE IF NOT EXISTS wiki_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    editor TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  INSERT INTO wiki_revisions (title, content, editor, created_at)
    SELECT title, content, author, updated_at FROM wiki_pages
    WHERE title NOT IN (SELECT title FROM wiki_revisions);
`);

 db.exec(`
   CREATE INDEX IF NOT EXISTS idx_topics_board_id_id ON topics(board_id, id DESC);
   CREATE INDEX IF NOT EXISTS idx_posts_topic_id_id ON posts(topic_id, id);
   CREATE INDEX IF NOT EXISTS idx_posts_author ON posts(author);
   CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
   CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
   CREATE INDEX IF NOT EXISTS idx_wiki_updated_at ON wiki_pages(updated_at DESC);
   CREATE INDEX IF NOT EXISTS idx_wiki_revisions_title_id ON wiki_revisions(title, id DESC);
   CREATE INDEX IF NOT EXISTS idx_board_moderators_username ON board_moderators(username);
 `);

function saveRevision(title: string, content: string, editor: string): void {
  const last = db.query("SELECT content FROM wiki_revisions WHERE title = ? ORDER BY id DESC LIMIT 1").get(title) as { content: string } | null;
  if (last?.content === content) return;
  db.query("INSERT INTO wiki_revisions (title, content, editor) VALUES (?, ?, ?)").run(title, content, editor);
}

function historyHtml(title: string): string {
  const revs = db.query("SELECT content, editor, created_at FROM wiki_revisions WHERE title = ? ORDER BY id DESC LIMIT 20").all(title) as any[];
  let out = `<h2>History (last 20 edits)</h2><table><tr><th>When (UTC)</th><th>Edited by</th><th>Text after this edit</th></tr>`;
  for (const r of revs) {
    out += `<tr><td>${esc(r.created_at)}</td><td>${esc(r.editor)}</td><td><details><summary>Show</summary><div class="wiki-content">${esc(r.content)}</div></details></td></tr>`;
  }
  return out + `</table>`;
}

function rich(text: string): string {
  let out = text.split(/(\[code\][\s\S]*?\[\/code\])/g).map((block, n) => {
    if (n % 2) return `<pre>${esc(block.slice(6, -7).trim()).replace(/\[/g, "&#91;")}</pre>`;
    return block.split(/(\[\[[^\[\]\n]{1,100}\]\])/g).map((part, i) => {
      if (i % 2 === 0) return esc(part);
      const title = part.slice(2, -2).trim();
      const found = db.query("SELECT 1 FROM wiki_pages WHERE title = ?").get(title);
      return `<a${found ? "" : ' class="missing"'} href="/wiki/${encodeURIComponent(title)}">${esc(title)}</a>`;
    }).join("");
  }).join("");
  const quote = /\[quote(?:=([^\[\]\n]{1,60}))?\]((?:(?!\[quote)[\s\S])*?)\[\/quote\]/g;
  let before = "";
  while (before !== out) {
    before = out;
    out = out.replace(quote, (_, who, body) => `<blockquote>${who ? `<strong>${who} wrote:</strong><br>` : ""}${body.trim()}</blockquote>`);
  }
  return out
    .replace(/\[(b|i)\]([\s\S]*?)\[\/\1\]/g, "<$1>$2</$1>")
    .replace(/\[url\](https?:\/\/[^\s\[\]]+)\[\/url\]/g, '<a href="$1" rel="nofollow noopener">$1</a>');
}

type RateLimitEntry = { count: number; resetAt: number };
const loginLimits = new Map<string, RateLimitEntry>();
const signupLimits = new Map<string, RateLimitEntry>();

function rateLimited(map: Map<string, RateLimitEntry>, key: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  let entry = map.get(key);
  if (!entry || entry.resetAt <= now) {
    entry = { count: 0, resetAt: now + windowMs };
    map.set(key, entry);
  }
  entry.count++;

  // Expire stale entries and cap memory use under username/IP spray attacks.
  if (map.size > 10_000) {
    for (const [storedKey, stored] of map) {
      if (stored.resetAt <= now) map.delete(storedKey);
    }
    while (map.size > 10_000) {
      const oldest = map.keys().next().value;
      if (oldest === undefined) break;
      map.delete(oldest);
    }
  }
  return entry.count > limit;
}

function esc(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]!));
}

function cookieValue(req: Req, name: string): string | null {
  const cookie = req.headers.get("cookie") ?? "";
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${escaped}=([^;]*)`));
  return match ? safeDecode(match[1]!) : null;
}

function findSession(req: Req): { id: string; username: string; csrf_token: string } | null {
  const sid = cookieValue(req, "sid");
  if (!sid) return null;
  const row = db.query(
    "SELECT username, csrf_token, expires_at FROM sessions WHERE id = ?"
  ).get(sid) as { username: string; csrf_token: string; expires_at: string } | null;
  if (!row || !Number.isFinite(Date.parse(row.expires_at)) || Date.parse(row.expires_at) <= Date.now()) {
    db.query("DELETE FROM sessions WHERE id = ?").run(sid);
    return null;
  }
  return { id: sid, username: row.username, csrf_token: row.csrf_token };
}

function currentUser(req: Req): string | null {
  return findSession(req)?.username ?? null;
}

function csrfToken(req: Req): string {
  const session = findSession(req);
  if (session) return session.csrf_token;
  const existing = cookieValue(req, "csrf");
  if (existing) return existing;
  const token = req.anonymousCsrf ?? crypto.randomUUID();
  req.anonymousCsrf = token;
  return token;
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

function makeSession(username: string): string {
  const id = crypto.randomUUID();
  const csrf = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  db.query("DELETE FROM sessions WHERE expires_at <= ?").run(new Date().toISOString());
  db.query("INSERT INTO sessions (id, username, csrf_token, expires_at) VALUES (?, ?, ?, ?)")
    .run(id, username, csrf, expiresAt);
  return id;
}

function destroySession(req: Req): void {
  const sid = cookieValue(req, "sid");
  if (sid) db.query("DELETE FROM sessions WHERE id = ?").run(sid);
}

function html(req: Req, body: string, status = 200, sid?: string): Response {
  const headers = new Headers({
    "Content-Type": "text/html; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
  });
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  if (sid) headers.append("Set-Cookie", `sid=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${7 * 24 * 60 * 60}${secure}`);
  if (req.anonymousCsrf) headers.append("Set-Cookie", `csrf=${req.anonymousCsrf}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${7 * 24 * 60 * 60}${secure}`);
  return new Response(
    `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>comforpedia</title><style>${CSS}</style></head><body><div class="wrap"><header><a href="/">comforpedia</a><p>A community forum and wiki</p></header>${nav(req)}<main>${body}</main><footer>Powered by comforpedia</footer></div></body></html>`,
    { status, headers },
  );
}

function redirect(path: string, sid?: string): Response {
  const headers = new Headers({ Location: path });
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  if (sid) headers.append("Set-Cookie", `sid=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${7 * 24 * 60 * 60}${secure}`);
  return new Response(null, { status: 302, headers });
}

function nav(req: Req): string {
  const user = currentUser(req);
  if (user) {
    return `<nav><a href="/">Home</a> <a href="/wiki">Wiki</a> <a href="/search">Search</a> <a href="/password">Password</a>${staffLinks(user)} <strong>${esc(user)}</strong> <form action="/logout" method="post" style="display:inline;margin:0"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit">Logout</button></form></nav>`;
  }
  return `<nav><a href="/">Home</a> <a href="/wiki">Wiki</a> <a href="/register">Register</a> <a href="/login">Login</a></nav>`;
}

function isMod(boardId: number, username: string): boolean {
  if (isAdmin(username)) return true;
  return !!db.query("SELECT 1 FROM board_moderators WHERE board_id = ? AND username = ?").get(boardId, username);
}

const PAGE_SIZE = 10;

function pageFromReq(req: Req): number {
  const page = Number(new URL(req.url).searchParams.get("page"));
  return Number.isSafeInteger(page) && page > 0 ? Math.min(page, 1_000_000) : 1;
}

function offsetFor(page: number): number {
  return (page - 1) * PAGE_SIZE;
}

function pagerHtml(baseUrl: string, page: number, pageSize: number, total: number): string {
  const totalPages = Math.ceil(total / pageSize);
  if (totalPages <= 1) return "";
  const prev = page > 1 ? `<a href="${baseUrl}?page=${page - 1}">‹ Prev</a>` : `<span style="color:#999">‹ Prev</span>`;
  const next = page < totalPages ? `<a href="${baseUrl}?page=${page + 1}">Next ›</a>` : `<span style="color:#999">Next ›</span>`;
  return `<div class="pager" style="margin:1rem 0">${prev} <strong>Page ${page} of ${totalPages}</strong> ${next}</div>`;
}

const CSS = `
* { box-sizing: border-box; }
body { margin: 0; padding: 12px; background: #f6f8fa; color: #333; font: 13px/1.5 Verdana, Arial, Helvetica, sans-serif; }
.wrap { max-width: 960px; margin: 0 auto; }
a { color: #07b; text-decoration: none; } a:hover { text-decoration: underline; }
header { background: #333; border-bottom: 5px solid #08c; padding: 10px 14px; }
header a { color: #fff; font: bold 24px "Trebuchet MS", sans-serif; }
header p { margin: 0; color: #bbb; font-size: 11px; }
nav { display: flex; flex-wrap: wrap; gap: 14px; align-items: center; background: #fff; border: 1px solid #ccc; padding: 6px 14px; margin-bottom: 12px; }
nav form, form[style] { display: inline; margin: 0; padding: 0; border: 0; background: none; }
nav button { margin: 0; padding: 0 6px; }
h1 { font-size: 18px; margin: 8px 0; }
h2, article h3 { background: #0a5a8a; color: #fff; font-size: 12px; margin: 14px 0 0; padding: 5px 10px; }
table { width: 100%; border-collapse: collapse; background: #fff; }
th, td { border: 1px solid #ccc; padding: 6px 10px; text-align: left; vertical-align: top; }
th { background: #e8eef3; font-size: 11px; }
tr:nth-child(odd) td { background: #f4f6f8; }
.title { font-weight: bold; font-size: 14px; }
.num { width: 64px; text-align: center; } .last { width: 180px; }
article h3 { display: flex; justify-content: space-between; }
.post { display: flex; background: #f1f1f1; border: 1px solid #ccc; }
.post aside { width: 150px; flex: none; padding: 10px; overflow-wrap: anywhere; }
.text { flex: 1; min-width: 0; background: #fff; border-left: 1px solid #ccc; padding: 10px; white-space: pre-wrap; overflow-wrap: anywhere; }
.actions { text-align: right; white-space: normal; }
form { display: block; margin: 0 0 12px; padding: 10px; background: #fff; border: 1px solid #ccc; }
label { display: block; font-weight: bold; margin: 6px 0; }
input, textarea { display: block; width: 100%; padding: 5px; border: 1px solid #aaa; font: inherit; }
textarea { min-height: 120px; }
button { cursor: pointer; font: inherit; padding: 3px 12px; }
button.del { background: none; border: 0; padding: 0; color: #a00; }
button.link { background: none; border: 0; padding: 0; color: #07b; }
.links { margin-top: 8px; font-size: 11px; }
.links a { display: block; margin: 4px 0; }
.links form { margin: 4px 0; padding: 0; border: 0; background: none; }
.msg { padding: 8px; background: #ffe6e6; border: 1px solid #f99; } .ok { background: #e6ffe6; border-color: #9c9; }
.wiki-content { white-space: pre-wrap; overflow-wrap: anywhere; background: #fff; border: 1px solid #ccc; padding: 12px; margin: 12px 0; }
.small { font-size: 11px; color: #666; }
a.missing { color: #b00; }
blockquote { margin: 6px 0; padding: 8px 10px; background: #f1f1f1; border: 1px solid #ccc; }
pre { background: #333; color: #fff; padding: 8px; overflow-x: auto; }
footer { border-top: 3px solid #0a5a8a; margin-top: 16px; padding: 6px; text-align: right; font-size: 11px; }
@media (max-width: 600px) { .last { display: none; } .post { display: block; } .post aside { width: auto; } .text { border-left: 0; } }
`;

function topicOnBoard(boardId: number, topicId: number): boolean {
  return !!db.query("SELECT 1 FROM topics WHERE id = ? AND board_id = ?").get(topicId, boardId);
}

function lastPost(where: string, id: number): string {
  const p = db.query(`SELECT p.author, p.created_at FROM posts p JOIN topics t ON t.id = p.topic_id WHERE ${where} = ? ORDER BY p.id DESC LIMIT 1`).get(id) as any;
  return p ? `${esc(p.created_at)}<br><span class="small">by ${esc(p.author)}</span>` : "Never";
}

function boardTable(boards: any[], user: string): string {
  let out = `<table><tr><th>Forum</th><th class="num">Topics</th><th class="num">Posts</th><th class="last">Last post</th></tr>`;
  for (const b of boards) {
    const posts = (db.query("SELECT COUNT(*) AS c FROM posts p JOIN topics t ON t.id = p.topic_id WHERE t.board_id = ?").get(b.id) as { c: number }).c;
    const role = b.created_by === user ? "Moderator (creator)" : isMod(b.id, user) ? "Moderator" : "Member";
    out += `<tr><td><a class="title" href="/board/${b.id}">${esc(b.name)}</a><br>${esc(b.description)}<br><span class="small">Created by ${esc(b.created_by)}. Your role: ${role}</span></td><td class="num">${b.topics}</td><td class="num">${posts}</td><td class="last">${lastPost("t.board_id", b.id)}</td></tr>`;
  }
  return out + `</table>`;
}

function topicTable(topics: any[], boardId: number): string {
  let out = `<table><tr><th>Topic</th><th class="num">Replies</th><th class="last">Last post</th></tr>`;
  for (const t of topics) {
    const n = (db.query("SELECT COUNT(*) AS c FROM posts WHERE topic_id = ?").get(t.id) as { c: number }).c;
    out += `<tr><td><a class="title" href="/board/${boardId}/topic/${t.id}">${esc(t.title)}</a> <span class="small">by ${esc(t.author)}</span></td><td class="num">${Math.max(n - 1, 0)}</td><td class="last">${lastPost("t.id", t.id)}</td></tr>`;
  }
  return out + `</table>`;
}

const EMPTY_DB_MSG = "This community is empty. The first thing to do is register.";

// ---------------- Auth pages ----------------

function authPage(req: Req, active: "login" | "register", msg = "", cls = ""): string {
  const csrf = `<input type="hidden" name="csrf" value="${esc(csrfToken(req))}">`;
  return `
    <h1>${active === "register" ? "Register" : "Login"}</h1>
    ${msg ? `<div class="msg ${cls}">${esc(msg)}</div>` : ""}
    <form method="post" action="/${active}">
      ${csrf}
      <label>Username <input name="username" required autocomplete="username"></label>
      ${active === "login" ? `<label>Password <input name="password" type="password" required autocomplete="current-password"></label>` : ""}
      <button type="submit">${active === "register" ? "Register" : "Login"}</button>
    </form>
    <p class="small">${active === "register" ? `Pick a username and you will be given a password. <a href="/login">Log in</a> if you have an account.` : `No account yet? <a href="/register">Register</a>.`}</p>
  `;
}

function genPassword(): string {
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------- Routes ----------------
const NO_IP = process.env.NOIP === "1";

const routes: Record<string, { GET?: Handler; POST?: Handler }> = {};

routes["/"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return html(req, authPage(req, "login"));
    const page = pageFromReq(req);
    const offset = offsetFor(page);
    const totalBoards = (db.query("SELECT COUNT(*) AS c FROM boards").get() as { c: number }).c;
    const boards = db.query(
      "SELECT b.id, b.name, b.description, b.created_by, COUNT(t.id) AS topics FROM boards b LEFT JOIN topics t ON t.board_id = b.id GROUP BY b.id ORDER BY b.id DESC LIMIT ? OFFSET ?",
    ).all(PAGE_SIZE, offset) as any[];
    const wiki = db.query("SELECT title, updated_at FROM wiki_pages ORDER BY updated_at DESC LIMIT 5").all() as any[];
    let body = `<h1>Home</h1><p class="small">Welcome, ${esc(user)}. You are a member of this community.</p>`;
    body += `<p><a href="/new-board">+ Create a board</a></p>`;
    body += `<h2>Boards</h2>`;
    if (boards.length === 0) body += `<p>${EMPTY_DB_MSG}</p>`;
    else {
      body += boardTable(boards, user);
    }
    body += pagerHtml("/", page, PAGE_SIZE, totalBoards);
    body += `<h2>Recent wiki pages</h2>`;
    if (wiki.length === 0) body += `<p>No wiki pages yet.</p>`;
    else {
      body += `<ul>`;
      for (const w of wiki) body += `<li><a href="/wiki/${encodeURIComponent(w.title)}">${esc(w.title)}</a></li>`;
      body += `</ul>`;
    }
    return html(req, body);
  },
  POST: async (req) => redirect("/login"),
};

routes["/register"] = {
  GET: (req) => {
    if (currentUser(req)) return redirect("/");
    return html(req, authPage(req, "register"));
  },
  POST: async (req) => {
    const form = await req.formData();
    const username = String(form.get("username") ?? "").trim();
    if (!username || username.length > 50) {
      return html(req, authPage(req, "register", "Invalid username.", ""));
    }
    const exists = db.query("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE").get(username);
    if (exists) {
      return html(req, authPage(req, "register", "Username already taken.", ""));
    }
    // const ip = req.clientIp ?? "unknown";
    // if (rateLimited(signupLimits, ip, 10, 60 * 60 * 1000)) {
    //   return html(req, authPage(req, "register", "Too many new accounts from this connection. Try again later.", ""), 429);
    // }
    const signupKey = NO_IP ? "all" : req.clientIp ?? "unknown";
    if (rateLimited(signupLimits, signupKey, NO_IP ? 30 : 10, 60 * 60 * 1000)) {
      return html(req, authPage(req, "register", "Too many new accounts. Try again later.", ""), 429);
    }
    //
    const plain = genPassword();
    const hash = await Bun.password.hash(plain);
    db.query("INSERT INTO users (username, password_hash) VALUES (?, ?)").run(username, hash);
    const body = `<h1>Registered</h1><p>Account created for <strong>${esc(username)}</strong>.</p><p class="msg ok">Your password: <code>${esc(plain)}</code></p><p class="small">Save this password. You will need it to log in.</p><p><a href="/login">Log in</a></p>`;
    return html(req, body);
  },
};

routes["/login"] = {
  GET: (req) => {
    if (currentUser(req)) return redirect("/");
    return html(req, authPage(req, "login"));
  },
  POST: async (req) => {
    const form = await req.formData();
    const username = String(form.get("username") ?? "").trim();
    const password = String(form.get("password") ?? "");
    if (!username || username.length > 50 || password.length > 1024) {
      return html(req, authPage(req, "login", "Invalid username or password.", ""), 400);
    }
    const row = db.query("SELECT password_hash FROM users WHERE username = ?").get(username) as { password_hash: string } | null;
    const ip = NO_IP ? null : req.clientIp ?? "unknown";
    const pairKey = `pair:${ip ?? "any"}:${username.toLowerCase()}`;
    if ((ip && rateLimited(loginLimits, `ip:${ip}`, 40, 15 * 60 * 1000)) ||
        rateLimited(loginLimits, pairKey, 10, 15 * 60 * 1000)) {
      return html(req, authPage(req, "login", "Too many attempts. Try again later.", ""), 429);
    }
    if (!row || !(await Bun.password.verify(password, row.password_hash))) {
      return html(req, authPage(req, "login", "Invalid username or password.", ""));
    }
    loginLimits.delete(pairKey);
    if (isBanned(username)) return html(req, authPage(req, "login", "This account is banned.", ""), 403);
    return redirect("/", makeSession(username));
  },
};

routes["/logout"] = {
  POST: (req) => {
    destroySession(req);
    const headers = new Headers({ Location: "/login" });
    const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
    headers.append("Set-Cookie", `sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`);
    headers.append("Set-Cookie", `csrf=; Path=/; SameSite=Lax; Max-Age=0${secure}`);
    return new Response(null, { status: 302, headers });
  },
};

// ---------------- Boards ----------------

routes["/boards"] = {
  GET: () => redirect("/"),
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const form = await req.formData();
    const name = String(form.get("name") ?? "").trim();
    const description = String(form.get("description") ?? "").trim();
    if (!name || name.length > 80 || description.length > 500) {
      return html(req, "<h1>Invalid board</h1><p>Board names are limited to 80 characters and descriptions to 500.</p>", 400);
    }
    const createBoard = db.transaction(() => {
      const row = db.query("INSERT INTO boards (name, description, created_by) VALUES (?, ?, ?) RETURNING id").get(name, description, user) as { id: number };
      db.query("INSERT INTO board_moderators (board_id, username) VALUES (?, ?)").run(row.id, user);
      return row.id;
    });
    const boardId = createBoard();
    return redirect(`/board/${boardId}`);
  },
};

routes["/board/:id"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const board = db.query("SELECT * FROM boards WHERE id = ?").get(boardId) as any | undefined;
    if (!board) return html(req, `<h1>Board not found</h1><a href="/boards">Back</a>`, 404);
    const page = pageFromReq(req);
    const offset = offsetFor(page);
    const totalTopics = (db.query("SELECT COUNT(*) AS c FROM topics WHERE board_id = ?").get(boardId) as { c: number }).c;
    // const topics = db.query("SELECT * FROM topics WHERE board_id = ? ORDER BY id DESC LIMIT ? OFFSET ?").all(boardId, PAGE_SIZE, offset) as any[];
    const topics = db.query("SELECT * FROM topics t WHERE board_id = ? ORDER BY (SELECT MAX(id) FROM posts WHERE topic_id = t.id) DESC LIMIT ? OFFSET ?").all(boardId, PAGE_SIZE, offset) as any[];
    //
    const amMod = board.created_by === user || isMod(boardId, user);
    let body = `<h1>${esc(board.name)}</h1><p class="small">${esc(board.description || "")}</p><p class="small">Created by ${esc(board.created_by)}</p>`;
    body += `<a href="/boards">All boards</a> `;
    if (amMod) body += `<a href="/board/${boardId}/mod">Moderators</a> <a href="/board/${boardId}/edit">Edit board</a> `;
    if (board.created_by === user) {
      const topicCount = (db.query("SELECT COUNT(*) AS c FROM topics WHERE board_id = ?").get(boardId) as { c: number }).c;
      if (topicCount === 0) body += `<form method="post" action="/board/${boardId}/delete" style="border:none;display:inline" onsubmit="return confirm('Delete this board?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Delete board</button></form>`;
    }
    body += `<p><a href="/board/${boardId}/new-topic">+ Post new topic</a></p>`;
    body += `<h2>Topics</h2>`;
    if (topics.length === 0) body += `<p>No topics yet. Create one.</p>`;
    else {
      body += topicTable(topics, boardId);
    }
    body += pagerHtml(`/board/${boardId}`, page, PAGE_SIZE, totalTopics);
    return html(req, body);
  },
};

routes["/board/:id/topics"] = {
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const form = await req.formData();
    const title = String(form.get("title") ?? "").trim();
    const content = String(form.get("content") ?? "").trim();
    if (!title || title.length > 120 || !content || content.length > 20_000 || !db.query("SELECT 1 FROM boards WHERE id = ?").get(boardId)) {
      return html(req, "<h1>Invalid topic</h1><p>Titles are limited to 120 characters and opening posts to 20,000.</p>", 400);
    }
    const createTopic = db.transaction(() => {
      const row = db.query("INSERT INTO topics (board_id, title, author) VALUES (?, ?, ?) RETURNING id").get(boardId, title, user) as { id: number };
      db.query("INSERT INTO posts (topic_id, author, content) VALUES (?, ?, ?)").run(row.id, user, content);
      return row.id;
    });
    const topicId = createTopic();
    return redirect(`/board/${boardId}/topic/${topicId}`);
  },
};

routes["/board/:id/edit"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const board = db.query("SELECT * FROM boards WHERE id = ?").get(boardId) as any | undefined;
    if (!board) return html(req, `<h1>Board not found</h1><a href="/boards">Back</a>`, 404);
    if (board.created_by !== user && !isMod(boardId, user)) return html(req, `<h1>Not a moderator</h1><a href="/board/${boardId}">Back</a>`, 403);
    const body = `<h1>Edit board — ${esc(board.name)}</h1><a href="/board/${boardId}">Back</a><form method="post" action="/board/${boardId}/edit"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Board name <input name="name" required value="${esc(board.name)}"></label><label>Description <textarea name="description">${esc(board.description || "")}</textarea></label><button type="submit">Save changes</button></form>`;
    return html(req, body);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const board = db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as any;
    if (!board || (board.created_by !== user && !isMod(boardId, user))) return redirect(`/board/${boardId}`);
    const form = await req.formData();
    const name = String(form.get("name") ?? "").trim();
    const description = String(form.get("description") ?? "").trim();
    if (!name || name.length > 80 || description.length > 500) {
      return html(req, "<h1>Invalid board</h1><p>Board names are limited to 80 characters and descriptions to 500.</p>", 400);
    }
    db.query("UPDATE boards SET name = ?, description = ? WHERE id = ?").run(name, description, boardId);
    return redirect(`/board/${boardId}`);
  },
};

routes["/board/:id/delete"] = {
  POST: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const board = db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as any;
    if (!board || board.created_by !== user) return redirect(`/board/${boardId}`);
    const topicCount = (db.query("SELECT COUNT(*) AS c FROM topics WHERE board_id = ?").get(boardId) as { c: number }).c;
    if (topicCount > 0) return html(req, `<h1>Board not empty</h1><p>Delete all topics first.</p><a href="/board/${boardId}">Back</a>`, 400);
    db.query("DELETE FROM board_moderators WHERE board_id = ?").run(boardId);
    db.query("DELETE FROM boards WHERE id = ?").run(boardId);
    return redirect("/boards");
  },
};

routes["/board/:id/topic/:tid"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const topicId = Number(req.params?.tid ?? 0);
    const topic = db.query("SELECT * FROM topics WHERE id = ? AND board_id = ?").get(topicId, boardId) as any | undefined;
    if (!topic) return html(req, `<h1>Topic not found</h1><a href="/board/${boardId}">Back</a>`, 404);
    const boardName = (db.query("SELECT name FROM boards WHERE id = ?").get(boardId) as any).name;
    const page = pageFromReq(req);
    const offset = offsetFor(page);
    const totalPosts = (db.query("SELECT COUNT(*) AS c FROM posts WHERE topic_id = ?").get(topicId) as { c: number }).c;
    const posts = db.query("SELECT * FROM posts WHERE topic_id = ? ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?").all(topicId, PAGE_SIZE, offset) as any[];
    const amMod = (db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as { created_by: string } | undefined)?.created_by === user || isMod(boardId, user);
    let body = `<h1>${esc(topic.title)}</h1><p class="small">Board: <a href="/board/${boardId}">${esc(boardName)}</a> | by ${esc(topic.author)}</p>`;
    body += `<a href="/board/${boardId}">Back to board</a> `;
    if (amMod) body += `<form method="post" action="/board/${boardId}/topic/${topicId}/delete" style="border:none;display:inline" onsubmit="return confirm('Delete topic?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Delete topic</button></form>`;
    const firstId = (db.query("SELECT MIN(id) AS id FROM posts WHERE topic_id = ?").get(topicId) as { id: number | null }).id;
    if (posts.length === 0) body += `<p>No replies yet.</p>`;
    else {
      for (const [i, p] of posts.entries()) {
        const base = `/board/${boardId}/topic/${topicId}/post/${p.id}`;
        let links = p.author !== user ? `<a href="/report/${p.id}">Report</a>` : "";
        if ((amMod || p.author === user) && (amMod || isFresh(p.created_at))) links += `<a href="${base}/edit">Edit</a>`;
        if ((amMod || p.author === user) && p.id !== firstId) links += `<form method="post" action="${base}/delete" onsubmit="return confirm('Delete post?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Delete</button></form>`;
        body += `<article><h3><span>${esc(p.created_at)} UTC</span><span>#${offset + i + 1}</span></h3><div class="post"><aside><strong>${esc(p.author)}</strong><div class="links">${links}</div></aside><div class="text">${rich(p.content)}</div></div></article>`;
      }
    }
    body += pagerHtml(`/board/${boardId}/topic/${topicId}`, page, PAGE_SIZE, totalPosts);
    body += `<h2>Quick reply</h2><form method="post" action="/board/${boardId}/topic/${topicId}/posts"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Your answer <textarea name="content" required></textarea></label><button type="submit">Post</button></form>`;
    return html(req, body);
  },
};

routes["/board/:id/topic/:tid/posts"] = {
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const topicId = Number(req.params?.tid ?? 0);
    const form = await req.formData();
    const content = String(form.get("content") ?? "").trim();
    if (!content || content.length > 20_000 || !topicOnBoard(boardId, topicId)) {
      return html(req, "<h1>Invalid reply</h1><p>Replies must contain 1–20,000 characters.</p>", 400);
    }
    db.query("INSERT INTO posts (topic_id, author, content) VALUES (?, ?, ?)").run(topicId, user, content);
    const n = (db.query("SELECT COUNT(*) AS c FROM posts WHERE topic_id = ?").get(topicId) as { c: number }).c;
    return redirect(`/board/${boardId}/topic/${topicId}?page=${Math.ceil(n / PAGE_SIZE)}`);
  },
};

routes["/board/:id/topic/:tid/delete"] = {
  POST: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const topicId = Number(req.params?.tid ?? 0);
    const board = db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as any;
    if (!board || (board.created_by !== user && !isMod(boardId, user))) return redirect(`/board/${boardId}`);
    if (!topicOnBoard(boardId, topicId)) return redirect(`/board/${boardId}`);
    const removeTopic = db.transaction(() => {
      db.query("DELETE FROM posts WHERE topic_id = ?").run(topicId);
      db.query("DELETE FROM topics WHERE id = ? AND board_id = ?").run(topicId, boardId);
    });
    removeTopic();
    return redirect(`/board/${boardId}`);
  },
};

routes["/board/:id/topic/:tid/post/:pid/delete"] = {
  POST: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const topicId = Number(req.params?.tid ?? 0);
    const postId = Number(req.params?.pid ?? 0);
    const board = db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as any;
    const post = db.query("SELECT author FROM posts WHERE id = ? AND topic_id = ?").get(postId, topicId) as any;
    const isModer = board && (board.created_by === user || isMod(boardId, user));
    if (!topicOnBoard(boardId, topicId) || !post || (post.author !== user && !isModer)) return redirect(`/board/${boardId}/topic/${topicId}`);
    const firstPost = db.query("SELECT id FROM posts WHERE topic_id = ? ORDER BY id ASC LIMIT 1").get(topicId) as { id: number } | null;
    if (firstPost?.id === postId) {
      return html(req, "<h1>Cannot delete opening post</h1><p>Delete the entire topic instead, or edit the opening post.</p>", 400);
    }
    db.query("DELETE FROM posts WHERE id = ?").run(postId);
    return redirect(`/board/${boardId}/topic/${topicId}`);
  },
};

const EDIT_MINUTES = 15;

// created_at is stored as UTC "YYYY-MM-DD HH:MM:SS"
function isFresh(createdAt: string): boolean {
  return Date.now() - Date.parse(createdAt.replace(" ", "T") + "Z") < EDIT_MINUTES * 60 * 1000;
}

function editablePost(req: Req, user: string) {
  const boardId = Number(req.params?.id);
  const topicId = Number(req.params?.tid);
  const post = db.query("SELECT p.id, p.author, p.content, p.created_at, b.created_by FROM posts p JOIN topics t ON t.id = p.topic_id JOIN boards b ON b.id = t.board_id WHERE p.id = ? AND t.id = ? AND b.id = ?").get(Number(req.params?.pid), topicId, boardId) as any;
  if (!post) return null;
  const mod = post.created_by === user || isMod(boardId, user);
  if (!mod && !(post.author === user && isFresh(post.created_at))) return null;
  return { ...post, boardId, topicId, url: `/board/${boardId}/topic/${topicId}` };
}

routes["/board/:id/topic/:tid/post/:pid/edit"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const post = editablePost(req, user);
    if (!post) return html(req, `<h1>You can't edit this post</h1>`, 403);
    return html(req, `<h1>Edit post</h1><a href="${post.url}">Back</a><form method="post" action="${post.url}/post/${post.id}/edit"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Message <textarea name="content" required>${esc(post.content)}</textarea></label><button type="submit">Save</button></form>`);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const post = editablePost(req, user);
    if (!post) return html(req, `<h1>You can't edit this post</h1>`, 403);
    const content = String((await req.formData()).get("content") ?? "").trim();
    if (!content || content.length > 20_000) return html(req, `<h1>Posts must contain 1–20,000 characters</h1>`, 400);
    db.query("UPDATE posts SET content = ? WHERE id = ?").run(content, post.id);
    const n = (db.query("SELECT COUNT(*) AS c FROM posts WHERE topic_id = ? AND id <= ?").get(post.topicId, post.id) as { c: number }).c;
    return redirect(`${post.url}?page=${Math.ceil(n / PAGE_SIZE)}`);
  },
};

routes["/board/:id/new-topic"] = {
  GET: (req) => {
    if (!currentUser(req)) return redirect("/login");
    const boardId = Number(req.params?.id);
    const board = db.query("SELECT name FROM boards WHERE id = ?").get(boardId) as { name: string } | null;
    if (!board) return html(req, `<h1>Board not found</h1><a href="/">Back</a>`, 404);
    return html(req, `<h1>Post new topic in ${esc(board.name)}</h1><a href="/board/${boardId}">Back</a><form method="post" action="/board/${boardId}/topics"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Title <input name="title" required maxlength="120"></label><label>Your question <textarea name="content" required maxlength="20000"></textarea></label><button type="submit">Ask</button></form>`);
  },
};

// ---------------- Moderation ----------------

routes["/board/:id/mod"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const board = db.query("SELECT * FROM boards WHERE id = ?").get(boardId) as any | undefined;
    if (!board) return html(req, `<h1>Board not found</h1>`, 404);
    if (board.created_by !== user && !isMod(boardId, user)) return html(req, `<h1>Not a moderator</h1><a href="/board/${boardId}">Back</a>`, 403);
    const mods = db.query("SELECT username FROM board_moderators WHERE board_id = ?").all(boardId) as { username: string }[];
    let body = `<h1>Moderators — ${esc(board.name)}</h1><a href="/board/${boardId}">Back</a>`;
    body += `<h2>Current moderators</h2><ul>`;
    for (const m of mods) {
      body += `<li>${esc(m.username)}${m.username === board.created_by ? " (creator)" : ""}${
        user !== board.created_by || m.username === board.created_by ? "" : ` <form method="post" action="/board/${boardId}/mod/remove/${encodeURIComponent(m.username)}" style="border:none;display:inline" onsubmit="return confirm('Remove moderator?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Remove</button></form>`
      }</li>`;
    }
    body += `</ul>`;
    body += `<h2>Add moderator</h2><form method="post" action="/board/${boardId}/mod"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Username <input name="username" required></label><button type="submit">Add moderator</button></form>`;
    return html(req, body);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const board = db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as any;
    if (!board || (board.created_by !== user && !isMod(boardId, user))) return redirect(`/board/${boardId}`);
    const form = await req.formData();
    const target = String(form.get("username") ?? "").trim();
    const exists = db.query("SELECT 1 FROM users WHERE username = ?").get(target);
    if (!exists) {
      return html(req, `<h1>User not found</h1><a href="/board/${boardId}/mod">Back</a>`);
    }
    db.query("INSERT OR IGNORE INTO board_moderators (board_id, username) VALUES (?, ?)").run(boardId, target);
    return redirect(`/board/${boardId}/mod`);
  },
};

routes["/board/:id/mod/remove/:username"] = {
  POST: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const boardId = Number(req.params?.id ?? 0);
    const target = safeDecode(req.params?.username ?? "");
    const board = db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as any;
    if (!board || board.created_by !== user) return redirect(`/board/${boardId}/mod`);
    if (target === board.created_by) return redirect(`/board/${boardId}/mod`);
    db.query("DELETE FROM board_moderators WHERE board_id = ? AND username = ?").run(boardId, target);
    return redirect(`/board/${boardId}/mod`);
  },
};

// ---------------- Wiki ----------------

routes["/wiki"] = {
  GET: (req) => {
    const user = currentUser(req);
    const page = pageFromReq(req);
    const offset = offsetFor(page);
    const totalPages = (db.query("SELECT COUNT(*) AS c FROM wiki_pages").get() as { c: number }).c;
    const pages = db.query("SELECT title, author, updated_at FROM wiki_pages ORDER BY updated_at DESC LIMIT ? OFFSET ?").all(PAGE_SIZE, offset) as any[];
    let body = `<h1>Wiki</h1><a href="/">Home</a>`;
    if (user) body += `<p><a href="/new-page">+ Create a page</a></p>`;
    body += `<h2>Pages</h2>`;
    if (pages.length === 0) body += `<p>No wiki pages yet.</p>`;
    else {
      body += `<ul>`;
      for (const p of pages) body += `<li><a href="/wiki/${encodeURIComponent(p.title)}">${esc(p.title)}</a> <span class="small">by ${esc(p.author)}</span></li>`;
      body += `</ul>`;
    }
    body += pagerHtml("/wiki", page, PAGE_SIZE, totalPages);
    return html(req, body);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const form = await req.formData();
    const title = String(form.get("title") ?? "").trim();
    const content = String(form.get("content") ?? "").trim();
    if (!title || title.length > 120 || content.length > 100_000) {
      return html(req, "<h1>Invalid wiki page</h1><p>Titles are limited to 120 characters and page content to 100,000.</p>", 400);
    }
    const existing = db.query("SELECT 1 FROM wiki_pages WHERE title = ?").get(title);
    if (existing) {
      db.query("UPDATE wiki_pages SET content = ?, updated_at = datetime('now') WHERE title = ?").run(content, title);
    } else {
      db.query("INSERT INTO wiki_pages (title, content, author) VALUES (?, ?, ?)").run(title, content, user);
    }
    saveRevision(title, content, user);
    return redirect(`/wiki/${encodeURIComponent(title)}`);
  },
};

routes["/wiki/:title"] = {
  GET: (req) => {
    const user = currentUser(req);
    const title = safeDecode(req.params?.title ?? "");
    const page = db.query("SELECT * FROM wiki_pages WHERE title = ?").get(title) as any | undefined;
    if (!page) {
      let body = `<h1>Page not found</h1><a href="/wiki">Wiki</a>`;
      if (user) body += `<h2>Create this page</h2><form method="post" action="/wiki/${encodeURIComponent(title)}"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Content <textarea name="content" required></textarea></label><button type="submit">Create page</button></form>`;
      return html(req, body, 404);
    }
    let body = `<h1>${esc(page.title)}</h1><p class="small">by ${esc(page.author)} · updated ${esc(page.updated_at)}</p><a href="/wiki">Wiki index</a>`;
    body += `<div class="wiki-content">${rich(page.content)}</div>`;
    if (user) {
      body += `<h2>Edit</h2><form method="post" action="/wiki/${encodeURIComponent(page.title)}"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Content <textarea name="content">${esc(page.content)}</textarea></label><button type="submit">Save</button></form>`;
    }
    body += historyHtml(page.title);
    return html(req, body);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const title = safeDecode(req.params?.title ?? "");
    const form = await req.formData();
    const content = String(form.get("content") ?? "").trim();
    if (!title || title.length > 120 || content.length > 100_000) {
      return html(req, "<h1>Invalid wiki page</h1><p>Titles are limited to 120 characters and page content to 100,000.</p>", 400);
    }
    db.query("INSERT INTO wiki_pages (title, content, author) VALUES (?, ?, ?) ON CONFLICT(title) DO UPDATE SET content = excluded.content, updated_at = datetime('now')").run(title, content, user);
    saveRevision(title, content, user);
    return redirect(`/wiki/${encodeURIComponent(title)}`);
  },
};

function passwordPage(req: Req, msg = "", cls = ""): Response {
  return html(req, `<h1>Change password</h1>${msg ? `<div class="msg ${cls}">${esc(msg)}</div>` : ""}<form method="post" action="/password"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Current password <input name="current" type="password" required></label><label>New password (8 characters or more) <input name="next" type="password" minlength="8" required></label><button type="submit">Change password</button></form>`);
}

routes["/password"] = {
  GET: (req) => {
    if (!currentUser(req)) return redirect("/login");
    const changed = new URL(req.url).searchParams.get("changed") === "1";
    return passwordPage(req, changed ? "Password changed." : "", changed ? "ok" : "");
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const form = await req.formData();
    const next = String(form.get("next") ?? "");
    const row = db.query("SELECT password_hash FROM users WHERE username = ?").get(user) as { password_hash: string };
    const current = String(form.get("current") ?? "");
    if (current.length > 1024 || !(await Bun.password.verify(current, row.password_hash))) return passwordPage(req, "Current password is wrong.");
    if (next.length < 8 || next.length > 1024) return passwordPage(req, "New password must be between 8 and 1,024 characters.");
    db.query("UPDATE users SET password_hash = ? WHERE username = ?").run(await Bun.password.hash(next), user);
    // Revoke every old session, then issue a fresh session for this browser.
    db.query("DELETE FROM sessions WHERE username = ?").run(user);
    const sid = makeSession(user);
    return redirect("/password?changed=1", sid);
  },
};

routes["/search"] = {
  GET: (req) => {
    if (!currentUser(req)) return redirect("/login");
    const q = (new URL(req.url).searchParams.get("q") ?? "").trim().slice(0, 100);
    let body = `<h1>Search</h1><form method="get" action="/search"><label>Words to find <input name="q" required value="${esc(q)}"></label><button type="submit">Search</button></form>`;
    if (q) {
      const like = `%${q.replace(/[\\%_]/g, "\\$&")}%`;
      const posts = db.query("SELECT t.id, t.board_id, t.title, p.author FROM posts p JOIN topics t ON t.id = p.topic_id WHERE p.content LIKE ?1 ESCAPE '\\' OR t.title LIKE ?1 ESCAPE '\\' ORDER BY p.id DESC LIMIT 30").all(like) as any[];
      const pages = db.query("SELECT title FROM wiki_pages WHERE title LIKE ?1 ESCAPE '\\' OR content LIKE ?1 ESCAPE '\\' LIMIT 30").all(like) as any[];
      body += `<h2>Posts</h2><ul>${posts.map((p) => `<li><a href="/board/${p.board_id}/topic/${p.id}">${esc(p.title)}</a> <span class="small">reply by ${esc(p.author)}</span></li>`).join("") || "<li>Nothing found</li>"}</ul>`;
      body += `<h2>Wiki pages</h2><ul>${pages.map((w) => `<li><a href="/wiki/${encodeURIComponent(w.title)}">${esc(w.title)}</a></li>`).join("") || "<li>Nothing found</li>"}</ul>`;
    }
    return html(req, body);
  },
};

routes["/new-board"] = {
  GET: (req) => {
    if (!currentUser(req)) return redirect("/login");
    return html(req, `<h1>Create a board</h1><a href="/">Back</a><form method="post" action="/boards"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Board name <input name="name" required></label><label>Description <textarea name="description"></textarea></label><button type="submit">Create board</button></form>`);
  },
};

routes["/new-page"] = {
  GET: (req) => {
    if (!currentUser(req)) return redirect("/login");
    return html(req, `<h1>Create a page</h1><a href="/wiki">Back</a><form method="post" action="/wiki"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Page title <input name="title" required></label><label>Content <textarea name="content"></textarea></label><button type="submit">Save page</button></form>`);
  },
};

// ---- admin and reports ----
db.exec(`
  CREATE TABLE IF NOT EXISTS bans (username TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT (datetime('now')));
  CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL, reporter TEXT NOT NULL,
    reason TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')), handled_by TEXT
  );
`);

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD ?? "";
if (ADMIN_PASSWORD) {
  if (ADMIN_PASSWORD.length < 8) throw new Error("ADMIN_PASSWORD needs 8 characters or more");
  db.query("INSERT INTO users (username, password_hash) VALUES ('admin', ?) ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash").run(await Bun.password.hash(ADMIN_PASSWORD));
  db.query("DELETE FROM sessions WHERE username = 'admin'").run();
  db.query("DELETE FROM bans WHERE username = 'admin'").run();
}

function isAdmin(username: string): boolean {
  return !!ADMIN_PASSWORD && username === "admin";
}

function isBanned(username: string): boolean {
  return !!db.query("SELECT 1 FROM bans WHERE username = ?").get(username);
}

function openReports(user: string): any[] {
  const rows = db.query("SELECT r.id, r.reporter, r.reason, p.id AS post_id, p.author, p.content, t.id AS topic_id, t.title, t.board_id FROM reports r JOIN posts p ON p.id = r.post_id JOIN topics t ON t.id = p.topic_id WHERE r.handled_by IS NULL ORDER BY r.id").all() as any[];
  return rows.filter((r) => isMod(r.board_id, user));
}

function staffLinks(user: string): string {
  const staff = isAdmin(user) || !!db.query("SELECT 1 FROM board_moderators WHERE username = ?").get(user);
  return (staff ? ` <a href="/reports">Reports (${openReports(user).length})</a>` : "") + (isAdmin(user) ? ` <a href="/admin">Admin</a>` : "");
}

function actionButton(req: Req, url: string, action: string, id: unknown, label: string): string {
  return `<form method="post" action="${url}" style="display:inline" onsubmit="return confirm('Are you sure?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><input type="hidden" name="action" value="${action}"><input type="hidden" name="id" value="${esc(id)}"><button type="submit" class="${action === "dismiss" || action === "unban" ? "link" : "del"}">${label}</button></form> `;
}

function removeTopicById(topicId: number): void {
  db.query("DELETE FROM posts WHERE topic_id = ?").run(topicId);
  db.query("DELETE FROM topics WHERE id = ?").run(topicId);
}

routes["/report/:pid"] = {
  GET: (req) => {
    if (!currentUser(req)) return redirect("/login");
    return html(req, `<h1>Report post</h1><form method="post" action="/report/${Number(req.params?.pid)}"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Why? <textarea name="reason" required maxlength="1000"></textarea></label><button type="submit">Send report</button></form>`);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const postId = Number(req.params?.pid);
    const reason = String((await req.formData()).get("reason") ?? "").trim();
    if (!reason || reason.length > 1000 || !db.query("SELECT 1 FROM posts WHERE id = ?").get(postId)) return html(req, "<h1>Invalid report</h1>", 400);
    if (!db.query("SELECT 1 FROM reports WHERE post_id = ? AND reporter = ? AND handled_by IS NULL").get(postId, user)) {
      db.query("INSERT INTO reports (post_id, reporter, reason) VALUES (?, ?, ?)").run(postId, user, reason);
    }
    return html(req, `<h1>Report sent</h1><a href="/">Home</a>`);
  },
};

routes["/reports"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    let body = `<h1>Open reports</h1>`;
    for (const r of openReports(user)) {
      body += `<h2>${esc(r.title)}</h2><div class="wiki-content"><a href="/board/${r.board_id}/topic/${r.topic_id}">Open topic</a><br>Post by <strong>${esc(r.author)}</strong>:<br>${rich(r.content)}<hr>${esc(r.reporter)} reported: ${esc(r.reason)}<br>${actionButton(req, "/reports", "dismiss", r.id, "Dismiss")}${actionButton(req, "/reports", "delete", r.id, "Delete post (opening post: whole topic)")}</div>`;
    }
    return html(req, body);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const form = await req.formData();
    const report = openReports(user).find((r) => r.id === Number(form.get("id")));
    if (!report) return redirect("/reports");
    db.query("UPDATE reports SET handled_by = ? WHERE id = ?").run(user, report.id);
    if (form.get("action") === "delete") {
      const first = db.query("SELECT MIN(id) AS id FROM posts WHERE topic_id = ?").get(report.topic_id) as { id: number };
      if (first.id === report.post_id) removeTopicById(report.topic_id);
      else db.query("DELETE FROM posts WHERE id = ?").run(report.post_id);
    }
    return redirect("/reports");
  },
};

routes["/admin"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user || !isAdmin(user)) return html(req, "<h1>Admins only</h1>", 403);
    const users = db.query("SELECT u.username, b.username AS banned FROM users u LEFT JOIN bans b ON b.username = u.username WHERE u.username != 'admin' ORDER BY u.id DESC").all() as any[];
    const boards = db.query("SELECT id, name FROM boards ORDER BY id").all() as any[];
    const pages = db.query("SELECT id, title FROM wiki_pages ORDER BY title").all() as any[];
    let body = `<h1>Admin</h1><p class="small">To delete single topics or posts, open them: you moderate every board.</p><h2>Users</h2><ul>`;
    for (const u of users) body += `<li>${esc(u.username)} ${actionButton(req, "/admin", u.banned ? "unban" : "ban", u.username, u.banned ? "Unban" : "Ban")}</li>`;
    body += `</ul><h2>Boards (deleting removes all topics and posts)</h2><ul>`;
    for (const b of boards) body += `<li><a href="/board/${b.id}">${esc(b.name)}</a> ${actionButton(req, "/admin", "board", b.id, "Delete")}</li>`;
    body += `</ul><h2>Wiki pages (deleting removes history too)</h2><ul>`;
    for (const w of pages) body += `<li><a href="/wiki/${encodeURIComponent(w.title)}">${esc(w.title)}</a> ${actionButton(req, "/admin", "wiki", w.id, "Delete")}</li>`;
    return html(req, body + `</ul>`);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user || !isAdmin(user)) return html(req, "<h1>Admins only</h1>", 403);
    const form = await req.formData();
    const action = String(form.get("action"));
    const id = String(form.get("id") ?? "");
    db.transaction(() => {
      if (action === "ban" && id !== "admin") {
        db.query("INSERT OR IGNORE INTO bans (username) VALUES (?)").run(id);
        db.query("DELETE FROM sessions WHERE username = ?").run(id);
      } else if (action === "unban") {
        db.query("DELETE FROM bans WHERE username = ?").run(id);
      } else if (action === "board") {
        for (const t of db.query("SELECT id FROM topics WHERE board_id = ?").all(Number(id)) as any[]) removeTopicById(t.id);
        db.query("DELETE FROM board_moderators WHERE board_id = ?").run(Number(id));
        db.query("DELETE FROM boards WHERE id = ?").run(Number(id));
      } else if (action === "wiki") {
        db.query("DELETE FROM wiki_revisions WHERE title = (SELECT title FROM wiki_pages WHERE id = ?)").run(Number(id));
        db.query("DELETE FROM wiki_pages WHERE id = ?").run(Number(id));
      }
    })();
    return redirect("/admin");
  },
};

// ---------------- Server ----------------

serve({
  development: process.env.NODE_ENV !== "production",
  maxRequestBodySize: 1_048_576,
  fetch: async (req, server) => {
    const url = new URL(req.url);
    const m = matchRoute(url.pathname);
    if (!m) return new Response("Not found", { status: 404 });
    const handler = req.method === "GET" || req.method === "HEAD" ? m.handler.GET : req.method === "POST" ? m.handler.POST : undefined;
    if (!handler) return new Response("Method not allowed", { status: 405 });

    if (req.method === "POST") {
      const origin = req.headers.get("origin");
      if (origin && (!URL.canParse(origin) || new URL(origin).host !== req.headers.get("host"))) {
        return new Response("Cross-site request blocked", { status: 403 });
      }
      const expected = csrfToken(req);
      if (expected) {
        const form = await req.clone().formData().catch(() => null);
        if (!form) return new Response("Bad request", { status: 400 });
        const got = String(form.get("csrf") ?? "");
        if (!got || !timingSafeEqual(got, expected)) return new Response("Invalid CSRF token", { status: 403 });
      }
    }

    const r = req as Req;
    r.params = m.params;
    r.clientIp = NO_IP ? undefined : server.requestIP(req)?.address ?? "unknown";
    return handler(r);
  },
});

console.log("comforpedia running on http://localhost:3000");

function matchRoute(pathname: string): { handler: { GET?: Handler; POST?: Handler }; params: Record<string, string> } | null {
  const exact = routes[pathname];
  if (exact) return { handler: exact, params: {} };
  for (const [pattern, handler] of Object.entries(routes)) {
    const segs = pattern.split("/");
    const urlSegs = pathname.split("/");
    if (segs.length !== urlSegs.length) continue;
    let ok = true;
    const params: Record<string, string> = {};
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]!;
      const u = urlSegs[i]!;
      if (s.startsWith(":")) params[s.slice(1)] = u;
      else if (s !== u) { ok = false; break; }
    }
    if (ok) return { handler, params };
  }
  return null;
}
