import { Database } from "bun:sqlite";
import { serve } from "bun";

const db = new Database("forum.sqlite");

db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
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
}
type Handler = (req: Req) => Response | Promise<Response>;

const sessions = new Map<string, { username: string; csrf: string; expires: number }>();

function esc(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]!));
}

function currentUser(req: Req): string | null {
  const cookie = req.headers.get("cookie") ?? "";
  const match = cookie.match(/(?:^|;\s*)sid=([^;]+)/);
  const sid = match?.[1];
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s || s.expires < Date.now()) {
    sessions.delete(sid);
    return null;
  }
  return s.username;
}

function csrfToken(req: Req): string | null {
  const cookie = req.headers.get("cookie") ?? "";
  const match = cookie.match(/(?:^|;\s*)sid=([^;]+)/);
  const sid = match?.[1];
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s || s.expires < Date.now()) return null;
  return s.csrf;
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
  sessions.set(id, { username, csrf: crypto.randomUUID(), expires: Date.now() + 7 * 24 * 60 * 60 * 1000 });
  return id;
}

function destroySession(req: Req): void {
  const cookie = req.headers.get("cookie") ?? "";
  const match = cookie.match(/(?:^|;\s*)sid=([^;]+)/);
  const dsid = match?.[1];
  if (dsid) sessions.delete(dsid);
}

function html(req: Req, body: string, status = 200, sid?: string): Response {
  const headers = new Headers({ "Content-Type": "text/html; charset=utf-8" });
  if (sid) headers.set("Set-Cookie", `sid=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${7 * 24 * 60 * 60}`);
  return new Response(
    `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>comforpedia</title><style>${CSS}</style></head><body>${nav(req)}${body}</body></html>`,
    { status, headers },
  );
}

function redirect(path: string, sid?: string): Response {
  const headers = new Headers({ Location: path });
  if (sid) headers.set("Set-Cookie", `sid=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${7 * 24 * 60 * 60}`);
  return new Response(null, { status: 302, headers });
}

function nav(req: Req): string {
  const user = currentUser(req);
  if (user) {
    return `<nav><a href="/">Home</a> <a href="/boards">Boards</a> <a href="/wiki">Wiki</a> <strong>${esc(user)}</strong> <form action="/logout" method="post" style="display:inline;margin:0"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit">Logout</button></form></nav>`;
  }
  return `<nav><a href="/">Home</a> <a href="/register">Register</a> <a href="/login">Login</a></nav>`;
}

function isMod(boardId: number, username: string): boolean {
  return !!db.query("SELECT 1 FROM board_moderators WHERE board_id = ? AND username = ?").get(boardId, username);
}

const PAGE_SIZE = 10;

function pageFromReq(req: Req): number {
  const page = Number(new URL(req.url).searchParams.get("page"));
  return Number.isFinite(page) && page > 0 ? page : 1;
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
* { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; }
body { margin: 0; padding: 1rem; max-width: 800px; margin: 0 auto; }
nav { border-bottom: 1px solid #ccc; padding-bottom: 0.5rem; margin-bottom: 1rem; display: flex; gap: 1rem; align-items: center; flex-wrap: wrap; }
nav a { text-decoration: none; color: #0066cc; }
nav form button { cursor: pointer; }
h1 { font-size: 1.25rem; margin-top: 0; }
table { width: 100%; border-collapse: collapse; margin: 1rem 0; }
th, td { border: 1px solid #ddd; padding: 0.5rem; text-align: left; }
th { background: #f5f5f5; }
form { margin: 1rem 0; padding: 1rem; border: 1px solid #ddd; border-radius: 4px; display: inline-block; }
label { display: block; margin: 0.5rem 0 0.25rem; font-weight: 600; }
input, textarea { width: 100%; padding: 0.4rem; border: 1px solid #ccc; border-radius: 3px; font-size: 1rem; }
button { cursor: pointer; padding: 0.4rem 0.8rem; font-size: 1rem; margin-top: 0.5rem; }
button.secondary { background: transparent; border: 1px solid #999; }
button.danger { color: #a00; }
textarea { min-height: 120px; font-family: inherit; }
.msg { margin: 1rem 0; padding: 0.5rem; background: #ffe6e6; border: 1px solid #f99; border-radius: 3px; }
.ok { background: #e6ffe6; border-color: #9f9; }
a.del { color: #a00; text-decoration: none; font-size: 0.9rem; }
button.del { background: none; border: 0; outline: none; box-shadow: none; padding: 0; margin: 0; color: #a00; cursor: pointer; font: inherit; text-decoration: underline; font-size: 0.9rem; -webkit-appearance: none; }
.wiki-content { white-space: pre-wrap; background: #fafafa; border: 1px solid #ddd; padding: 1rem; border-radius: 4px; margin: 1rem 0; }
.small { font-size: 0.85rem; color: #555; }
.pager a { margin: 0 0.4rem; text-decoration: none; color: #0066cc; }
code { background: #eee; padding: 0 0.2rem; border-radius: 2px; }
`;

const EMPTY_DB_MSG = "This community is empty. The first thing to do is register.";

// ---------------- Auth pages ----------------

function authPage(req: Req, active: "login" | "register", msg = "", cls = ""): string {
  const csrf = `<input type="hidden" name="csrf" value="${esc(csrfToken(req))}">`;
  return `
    <h1>${active === "register" ? "Register" : "Login"}</h1>
    ${msg ? `<div class="msg ${cls}">${esc(msg)}</div>` : ""}
    <form method="post">
      ${csrf}
      <label>Username <input name="username" required autocomplete="username"></label>
      ${active === "login" ? `<label>Password <input name="password" type="password" required autocomplete="current-password"></label>` : ""}
      <button type="submit">${active === "register" ? "Register" : "Login"}</button>
    </form>
    <p class="small">New community: register with only a username, you will be given a password.</p>
    <p class="small">Already have an account? <a href="/login">Log in</a>.</p>
    <p class="small">Don't have an account? <a href="/register">Register</a>.</p>
  `;
}

function genPassword(): string {
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------- Routes ----------------

const routes: Record<string, { GET?: Handler; POST?: Handler }> = {};

routes["/"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return html(req, authPage(req, "login"));
    const page = pageFromReq(req);
    const offset = offsetFor(page);
    const totalBoards = (db.query("SELECT COUNT(*) AS c FROM boards").get() as { c: number }).c;
    const boards = db.query(
      "SELECT b.id, b.name, b.description, b.created_by, COUNT(t.id) AS topics FROM boards b LEFT JOIN topics t ON t.board_id = b.id GROUP BY b.id ORDER BY b.created_at DESC LIMIT ? OFFSET ?",
    ).all(PAGE_SIZE, offset) as any[];
    const wiki = db.query("SELECT title, updated_at FROM wiki_pages ORDER BY updated_at DESC LIMIT 5").all() as any[];
    let body = `<h1>Home</h1><p class="small">Welcome, ${esc(user)}. You are a member of this community.</p>`;
    body += `<h2>Create a board</h2><form method="post" action="/boards"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Board name <input name="name" required></label><label>Description <textarea name="description"></textarea></label><button type="submit">Create board</button></form>`;
    body += `<h2>Boards</h2>`;
    if (boards.length === 0) body += `<p>${EMPTY_DB_MSG}</p>`;
    else {
      body += `<table><tr><th>Board</th><th>Description</th><th>Topics</th><th>Created by</th><th>Your role</th></tr>`;
      for (const b of boards) {
        const isCreator = b.created_by === user;
        const mod = isCreator || isMod(b.id, user);
        body += `<tr><td><a href="/board/${b.id}">${esc(b.name)}</a></td><td>${esc(b.description)}</td><td>${b.topics}</td><td>${esc(b.created_by)}</td><td>${mod ? "Moderator" : "Member"}${isCreator ? " (creator)" : ""}</td></tr>`;
      }
      body += `</table>`;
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
    const exists = db.query("SELECT 1 FROM users WHERE username = ?").get(username);
    if (exists) {
      return html(req, authPage(req, "register", "Username already taken.", ""));
    }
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
    const row = db.query("SELECT password_hash FROM users WHERE username = ?").get(username) as { password_hash: string } | undefined;
    if (!row || !(await Bun.password.verify(password, row.password_hash))) {
      return html(req, authPage(req, "login", "Invalid username or password.", ""));
    }
    const sid = makeSession(username);
    return redirect("/", sid);
  },
};

routes["/logout"] = {
  POST: (req) => {
    destroySession(req);
    return redirect("/login");
  },
};

// ---------------- Boards ----------------

routes["/boards"] = {
  GET: (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const page = pageFromReq(req);
    const offset = offsetFor(page);
    const totalBoards = (db.query("SELECT COUNT(*) AS c FROM boards").get() as { c: number }).c;
    const boards = db.query(
      "SELECT b.id, b.name, b.description, b.created_by, COUNT(t.id) AS topics FROM boards b LEFT JOIN topics t ON t.board_id = b.id GROUP BY b.id ORDER BY b.created_at DESC LIMIT ? OFFSET ?",
    ).all(PAGE_SIZE, offset) as any[];
    let body = `<h1>Boards</h1><a href="/">Home</a>`;
    body += `<h2>Create a board</h2><form method="post" action="/boards"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Board name <input name="name" required></label><label>Description <textarea name="description"></textarea></label><button type="submit">Create board</button></form>`;
    body += `<h2>All boards</h2>`;
    if (boards.length === 0) body += `<p>${EMPTY_DB_MSG}</p>`;
    else {
      body += `<table><tr><th>Board</th><th>Description</th><th>Topics</th><th>Created by</th><th>Your role</th></tr>`;
      for (const b of boards) {
        const isCreator = b.created_by === user;
        const mod = isCreator || isMod(b.id, user);
        body += `<tr><td><a href="/board/${b.id}">${esc(b.name)}</a></td><td>${esc(b.description)}</td><td>${b.topics}</td><td>${esc(b.created_by)}</td><td>${mod ? "Moderator" : "Member"}${isCreator ? " (creator)" : ""}</td></tr>`;
      }
      body += `</table>`;
    }
    body += pagerHtml("/boards", page, PAGE_SIZE, totalBoards);
    return html(req, body);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const form = await req.formData();
    const name = String(form.get("name") ?? "").trim();
    const description = String(form.get("description") ?? "").trim();
    if (!name) return redirect("/boards");
    const row = db.query("INSERT INTO boards (name, description, created_by) VALUES (?, ?, ?) RETURNING id").get(name, description, user) as { id: number };
    const boardId = row.id;
    db.query("INSERT INTO board_moderators (board_id, username) VALUES (?, ?)").run(boardId, user);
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
    const topics = db.query("SELECT * FROM topics WHERE board_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?").all(boardId, PAGE_SIZE, offset) as any[];
    const amMod = board.created_by === user || isMod(boardId, user);
    let body = `<h1>${esc(board.name)}</h1><p class="small">${esc(board.description || "")}</p><p class="small">Created by ${esc(board.created_by)}</p>`;
    body += `<a href="/boards">All boards</a> `;
    if (amMod) body += `<a href="/board/${boardId}/mod">Moderators</a> <a href="/board/${boardId}/edit">Edit board</a> `;
    if (board.created_by === user) {
      const topicCount = (db.query("SELECT COUNT(*) AS c FROM topics WHERE board_id = ?").get(boardId) as { c: number }).c;
      if (topicCount === 0) body += `<form method="post" action="/board/${boardId}/delete" style="border:none;display:inline" onsubmit="return confirm('Delete this board?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Delete board</button></form>`;
    }
    body += `<h2>Create a topic</h2><form method="post" action="/board/${boardId}/topics"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Title <input name="title" required></label><label>Your question <textarea name="content" required></textarea></label><button type="submit">Ask</button></form>`;
    body += `<h2>Topics</h2>`;
    if (topics.length === 0) body += `<p>No topics yet. Create one.</p>`;
    else {
      body += `<ul>`;
      for (const t of topics) body += `<li><a href="/board/${boardId}/topic/${t.id}">${esc(t.title)}</a> <span class="small">by ${esc(t.author)}</span></li>`;
      body += `</ul>`;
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
    if (!title || !content) return redirect(`/board/${boardId}`);
    const row = db.query("INSERT INTO topics (board_id, title, author) VALUES (?, ?, ?) RETURNING id").get(boardId, title, user) as { id: number };
    const topicId = row.id;
    db.query("INSERT INTO posts (topic_id, author, content) VALUES (?, ?, ?)").run(topicId, user, content);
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
    if (!name) return redirect(`/board/${boardId}/edit`);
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
    const posts = db.query("SELECT * FROM posts WHERE topic_id = ? ORDER BY created_at ASC LIMIT ? OFFSET ?").all(topicId, PAGE_SIZE, offset) as any[];
    const amMod = (db.query("SELECT created_by FROM boards WHERE id = ?").get(boardId) as { created_by: string } | undefined)?.created_by === user || isMod(boardId, user);
    let body = `<h1>${esc(topic.title)}</h1><p class="small">Board: <a href="/board/${boardId}">${esc(boardName)}</a> | by ${esc(topic.author)}</p>`;
    body += `<a href="/board/${boardId}">Back to board</a> `;
    if (amMod) body += `<form method="post" action="/board/${boardId}/topic/${topicId}/delete" style="border:none;display:inline" onsubmit="return confirm('Delete topic?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Delete topic</button></form>`;
    body += `<h2>Replies</h2><form method="post" action="/board/${boardId}/topic/${topicId}/posts"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Your answer <textarea name="content" required></textarea></label><button type="submit">Post</button></form>`;
    if (posts.length === 0) body += `<p>No replies yet.</p>`;
    else {
      for (const p of posts) {
        body += `<div style="border:1px solid #ddd;padding:0.5rem;margin:0.5rem 0;border-radius:4px"><p class="small">${esc(p.author)} <span class="small">${esc(p.created_at)}</span></p><div>${esc(p.content)}</div>`;
        if (amMod) body += ` <form method="post" action="/board/${boardId}/topic/${topicId}/post/${p.id}/delete" style="border:none;display:inline" onsubmit="return confirm('Delete post?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Delete</button></form>`;
        body += `</div>`;
      }
    }
    body += pagerHtml(`/board/${boardId}/topic/${topicId}`, page, PAGE_SIZE, totalPosts);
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
    if (!content) return redirect(`/board/${boardId}/topic/${topicId}`);
    db.query("INSERT INTO posts (topic_id, author, content) VALUES (?, ?, ?)").run(topicId, user, content);
    return redirect(`/board/${boardId}/topic/${topicId}`);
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
    db.query("DELETE FROM posts WHERE topic_id = ?").run(topicId);
    db.query("DELETE FROM topics WHERE id = ? AND board_id = ?").run(topicId, boardId);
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
    if (!post || (post.author !== user && !isModer)) return redirect(`/board/${boardId}/topic/${topicId}`);
    db.query("DELETE FROM posts WHERE id = ?").run(postId);
    return redirect(`/board/${boardId}/topic/${topicId}`);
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
        m.username === user ? "" : ` <form method="post" action="/board/${boardId}/mod/remove/${encodeURIComponent(m.username)}" style="border:none;display:inline" onsubmit="return confirm('Remove moderator?')"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><button type="submit" class="del">Remove</button></form>`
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
    const target = decodeURIComponent(req.params?.username ?? "");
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
    if (user) body += ` <h2>Create / edit a page</h2><form method="post" action="/wiki"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Page title <input name="title" required></label><label>Content <textarea name="content"></textarea></label><button type="submit">Save page</button></form>`;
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
    if (!title) return redirect("/wiki");
    const existing = db.query("SELECT 1 FROM wiki_pages WHERE title = ?").get(title);
    if (existing) {
      db.query("UPDATE wiki_pages SET content = ?, updated_at = datetime('now') WHERE title = ?").run(content, title);
    } else {
      db.query("INSERT INTO wiki_pages (title, content, author) VALUES (?, ?, ?)").run(title, content, user);
    }
    return redirect(`/wiki/${encodeURIComponent(title)}`);
  },
};

routes["/wiki/:title"] = {
  GET: (req) => {
    const user = currentUser(req);
    const title = decodeURIComponent(req.params?.title ?? "");
    const page = db.query("SELECT * FROM wiki_pages WHERE title = ?").get(title) as any | undefined;
    if (!page) {
      let body = `<h1>Page not found</h1><a href="/wiki">Wiki</a>`;
      if (user) body += ` <p>Create it: <a href="/wiki">create page</a>.</p>`;
      return html(req, body, 404);
    }
    let body = `<h1>${esc(page.title)}</h1><p class="small">by ${esc(page.author)} · updated ${esc(page.updated_at)}</p><a href="/wiki">Wiki index</a>`;
    body += `<div class="wiki-content">${esc(page.content)}</div>`;
    if (user) {
      body += `<h2>Edit</h2><form method="post" action="/wiki/${encodeURIComponent(page.title)}"><input type="hidden" name="csrf" value="${esc(csrfToken(req))}"><label>Content <textarea name="content">${esc(page.content)}</textarea></label><button type="submit">Save</button></form>`;
    }
    return html(req, body);
  },
  POST: async (req) => {
    const user = currentUser(req);
    if (!user) return redirect("/login");
    const title = decodeURIComponent(req.params?.title ?? "");
    const form = await req.formData();
    const content = String(form.get("content") ?? "").trim();
    db.query("INSERT INTO wiki_pages (title, content, author) VALUES (?, ?, ?) ON CONFLICT(title) DO UPDATE SET content = excluded.content, updated_at = datetime('now'), author = excluded.author").run(title, content, user);
    return redirect(`/wiki/${encodeURIComponent(title)}`);
  },
};

// ---------------- Server ----------------

serve({
  development: { hmr: true, console: true },
  fetch: async (req) => {
    const url = new URL(req.url);
    const m = matchRoute(url.pathname);
    if (!m) return new Response("Not found", { status: 404 });
    const handler = req.method === "GET" ? m.handler.GET : m.handler.POST;
    if (!handler) return new Response("Method not allowed", { status: 405 });

    if (req.method === "POST") {
      const expected = csrfToken(req);
      if (expected) {
        const clone = req.clone();
        const form = await clone.formData();
        const got = String(form.get("csrf") ?? "");
        if (!got || !timingSafeEqual(got, expected)) return new Response("Invalid CSRF token", { status: 403 });
      }
    }

    const r = req as Req;
    r.params = m.params;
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
