// src/services/tokenService.js
//
// PASSO 1: Entender os dois tokens
//
// ACCESS TOKEN  → vida curta (15min), viaja no header Authorization
//                 se vazar, o dano é limitado (expira logo)
//
// REFRESH TOKEN → vida longa (7 dias), viaja em cookie httpOnly
//                 httpOnly = JavaScript do browser NÃO consegue ler
//                 isso protege contra XSS
//
// São assinados com SECRETS DIFERENTES propositalmente.
// Se um secret vazar, o outro ainda está seguro.

const jwt = require('jsonwebtoken');

// ─── Geração ───────────────────────────────────────────────────────────────

function generateAccessToken(payload) {
  // payload = o que fica dentro do token (ex: { userId, email, role })
  // NÃO coloque senha ou dados sensíveis aqui — o payload é decodificável
  return jwt.sign(payload, process.env.ACCESS_TOKEN_SECRET, {
    expiresIn: process.env.ACCESS_TOKEN_EXPIRES, // '15m'
  });
}

function generateRefreshToken(payload) {
  return jwt.sign(payload, process.env.REFRESH_TOKEN_SECRET, {
    expiresIn: process.env.REFRESH_TOKEN_EXPIRES, // '7d'
  });
}

// ─── Verificação ───────────────────────────────────────────────────────────

function verifyAccessToken(token) {
  // jwt.verify lança exceção se:
  //   - assinatura inválida (token adulterado)
  //   - token expirado (TokenExpiredError)
  //   - token malformado
  // Por isso sempre use dentro de try/catch
  return jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
}

function verifyRefreshToken(token) {
  return jwt.verify(token, process.env.REFRESH_TOKEN_SECRET);
}

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
};
