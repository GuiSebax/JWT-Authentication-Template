// src/models/store.js
//
// Em produção, isso seria seu banco de dados (PostgreSQL, MySQL, etc.)
// Aqui usamos arrays em memória só pra não precisar configurar banco
// e focar no fluxo de autenticação.

const bcrypt = require('bcryptjs');

// "tabela" de usuários
const users = [];

// "tabela" de refresh tokens válidos
// guardamos aqui pra poder invalidar no logout
// Em produção: tabela no banco ou conjunto no Redis
const refreshTokens = new Set();

// ─── Usuários ──────────────────────────────────────────────────────────────

async function createUser(email, password) {
  const existingUser = users.find((u) => u.email === email);
  if (existingUser) throw new Error('Email já cadastrado');

  // NUNCA guarde senha em texto puro
  // bcrypt gera um hash com salt automaticamente
  // o número 12 é o "cost factor" — quanto maior, mais seguro e mais lento
  const passwordHash = await bcrypt.hash(password, 12);

  const user = {
    id: Date.now().toString(),
    email,
    passwordHash,
  };

  users.push(user);
  return user;
}

async function findUserByEmail(email) {
  return users.find((u) => u.email === email) || null;
}

async function validatePassword(plainPassword, hash) {
  // bcrypt.compare lida com o salt automaticamente
  return bcrypt.compare(plainPassword, hash);
}

// ─── Refresh Tokens ────────────────────────────────────────────────────────

function saveRefreshToken(token) {
  refreshTokens.add(token);
}

function isRefreshTokenValid(token) {
  return refreshTokens.has(token);
}

function deleteRefreshToken(token) {
  refreshTokens.delete(token);
}

module.exports = {
  createUser,
  findUserByEmail,
  validatePassword,
  saveRefreshToken,
  isRefreshTokenValid,
  deleteRefreshToken,
};
