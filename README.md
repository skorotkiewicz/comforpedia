# comforpedia

A community-built forum and wiki. Starts completely empty - everything (boards, topics, wiki pages, moderators) is created by users after registering.

![](dev/screenshot.png)

## Run

```bash
bun install
bun index.ts
```

Then open `http://localhost:3000/`.

## How it works

- **Register** with only a username - you're given a system-generated password to save.
- **Log in** with that password.
- **Create boards** - the board creator becomes its moderator and can add/remove other moderators.
- **Create topics** (with a title and your question/content) and **reply** to them.
- **Create and edit wiki pages** - any logged-in user can make pages.
- **Delete** your own posts; moderators can delete any post or topic on their board; board creators can delete empty boards.
- Everything is saved to `forum.sqlite` (created on first run).

## Admin

Set `ADMIN_PASSWORD=<pass>` before starting the server. The first user named `admin` is created automatically with that password. Log in as `admin` to access:

- `/admin` - ban/unban users, delete boards and wiki pages.
- `/reports` - view and handle reports filed by users on posts.

## Type check

```bash
bun check index.ts
```

## Notes

- Sessions are in-memory only - restarting the server logs everyone out.
- Set `NODE_ENV=production` to turn off development mode and enable Secure cookies.
- Set `NOIP=1` to disable IP-based rate limiting (useful behind Tor / single-IP setups).
