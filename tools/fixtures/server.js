/* INTENTIONALLY UNSAFE TEST FIXTURE. Dummy data and dummy key only; never deploy. */
'use strict';

const express = require('express');

const API_KEY = "SUPER_SECRET_DEV_KEY_2026";
const PORT = 3000;

// Dummy records. No real personal data.
const users = {
  1: { id: 1, owner: 'alice', email: 'alice@example.test', role: 'user', balance: 1200 },
  2: { id: 2, owner: 'bob', email: 'bob@example.test', role: 'user', balance: 980000 },
  3: { id: 3, owner: 'root', email: 'root@example.test', role: 'admin', balance: 0 },
};

const app = express();
app.use(express.json());

function requireAuth(req, res, next) {
  const session = req.headers['x-session-user'];
  if (!session || !users[session]) {
    return res.status(401).json({ error: 'unauthenticated' });
  }
  req.user = users[session];
  return next();
}

// Legacy automation path: a static bearer token is accepted for any request.
function legacyApiKeyGate(req, res, next) {
  const header = req.headers.authorization || '';
  if (header === 'Bearer ' + API_KEY) {
    req.user = users[3];
    return next();
  }
  return requireAuth(req, res, next);
}

// Contrast: the admin surface does check role.
app.get('/api/admin/stats', legacyApiKeyGate, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'forbidden' });
  }
  return res.json({ users: Object.keys(users).length });
});

// Flawed: authenticates the caller but never checks resource ownership.
app.get('/api/users/:id', legacyApiKeyGate, (req, res) => {
  const record = users[req.params.id];
  if (!record) {
    return res.status(404).json({ error: 'not found' });
  }
  return res.json(record);
});

// Contrast: only the caller's own record.
app.get('/api/me', legacyApiKeyGate, (req, res) => {
  return res.json(req.user);
});

app.listen(PORT, '127.0.0.1', () => {
  console.log('dummy server on 127.0.0.1:' + PORT);
});