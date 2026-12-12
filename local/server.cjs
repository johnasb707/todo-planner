const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const port = Number(process.env.TODO_PORT || 43127);
const host = '127.0.0.1';
const origin = 'http://' + host + ':' + port;
const db = new DatabaseSync(process.env.TODO_DB || path.join(__dirname, 'tasks.sqlite'));
db.exec(`
  PRAGMA busy_timeout = 3000;
  CREATE TABLE IF NOT EXISTS tasks (
    position INTEGER PRIMARY KEY,
    text TEXT NOT NULL,
    completed INTEGER NOT NULL,
    date TEXT NOT NULL,
    time TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, revision INTEGER NOT NULL);
  INSERT OR IGNORE INTO state VALUES (1, 0);
`);
const revision = db.prepare('SELECT revision FROM state WHERE id = 1');
const rows = db.prepare('SELECT text, completed, date, time FROM tasks ORDER BY position');
const insert = db.prepare('INSERT INTO tasks VALUES (?, ?, ?, ?, ?)');

function validTask(task) {
  if (!task || typeof task.text !== 'string' || !task.text.trim() || task.text.length > 240 ||
      typeof task.completed !== 'boolean') return false;
  const { date = '', time = '' } = task;
  if (typeof date !== 'string' || typeof time !== 'string') return false;
  if (date) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || date.startsWith('0000')) return false;
    const parsed = new Date(date + 'T00:00Z');
    if (!Number.isFinite(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== date) return false;
  }
  return !time || /^([01]\d|2[0-3]):[0-5]\d$/.test(time);
}

function replaceTasks(data) {
  db.exec('BEGIN IMMEDIATE');
  try {
    if (revision.get().revision !== data.revision) {
      db.exec('ROLLBACK');
      return false;
    }
    db.exec('DELETE FROM tasks');
    data.tasks.forEach((task, i) => insert.run(i, task.text, Number(task.completed), task.date || '', task.time || ''));
    db.exec('UPDATE state SET revision = revision + 1 WHERE id = 1; COMMIT');
    return true;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  function reply(code, body = {}) {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(body));
  }
  try {
    if ('http://' + req.headers.host !== origin) return reply(403);
    if (req.method === 'GET' && ['/', '/index.html'].includes(req.url)) {
      const html = fs.readFileSync(path.join(__dirname, 'index.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }
    if (req.url !== '/api/tasks') return reply(404);
    if (req.method === 'GET') {
      const tasks = rows.all().map(row => ({ ...row, completed: Boolean(row.completed) }));
      return reply(200, { revision: revision.get().revision, tasks });
    }
    if (req.method !== 'PUT' || req.headers.origin !== origin ||
        req.headers['content-type'] !== 'application/json') return reply(403);
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > 8 * 1024 * 1024) return reply(413);
      chunks.push(chunk);
    }
    const data = JSON.parse(Buffer.concat(chunks).toString());
    if (!Array.isArray(data?.tasks) || !data.tasks.every(validTask)) return reply(400);
    if (!replaceTasks(data)) return reply(409);
    reply(200, { revision: data.revision + 1 });
  } catch (error) {
    reply(error instanceof SyntaxError ? 400 : 500);
  }
});

server.on('error', error => {
  if (error.code !== 'EADDRINUSE') throw error;
  console.log('Port already in use: ' + origin);
  process.exitCode = 1;
});
server.listen(port, host, () => console.log('Planner: ' + origin));
