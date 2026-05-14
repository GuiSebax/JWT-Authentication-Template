// src/controllers/authController.js
//
// PASSO 3: Os controllers de autenticação
//
// Aqui ficam as 4 operações do ciclo de vida da autenticação:
//   POST /auth/register  → cria usuário
//   POST /auth/login     → valida credenciais, devolve tokens
//   POST /auth/refresh   → recebe refresh token, devolve novo access token
//   POST /auth/logout    → invalida o refresh token

const {
  createUser,
  findUserByEmail,
  validatePassword,
  saveRefreshToken,
  isRefreshTokenValid,
  deleteRefreshToken,
} = require('../models/store');

const {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
} = require('../services/tokenService');

// Configuração do cookie que vai carregar o refresh token
const REFRESH_COOKIE_OPTIONS = {
  httpOnly: true,    // JS do browser não consegue ler → protege contra XSS
  secure: process.env.NODE_ENV === 'production', // só HTTPS em prod
  sameSite: 'strict', // não envia em requests cross-site → protege contra CSRF
  maxAge: 7 * 24 * 60 * 60 * 1000, // 7 dias em millisegundos
};

// ─── Register ──────────────────────────────────────────────────────────────

async function register(req, res) {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email e senha são obrigatórios' });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: 'Senha deve ter no mínimo 8 caracteres' });
    }

    const user = await createUser(email, password);

    // Não devolve o hash da senha, claro
    res.status(201).json({
      message: 'Usuário criado com sucesso',
      user: { id: user.id, email: user.email },
    });
  } catch (error) {
    if (error.message === 'Email já cadastrado') {
      return res.status(409).json({ error: error.message });
    }
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
}

// ─── Login ─────────────────────────────────────────────────────────────────

async function login(req, res) {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email e senha são obrigatórios' });
    }

    const user = await findUserByEmail(email);

    // IMPORTANTE: mesma mensagem de erro para "usuário não existe" e "senha errada"
    // Se você diferenciar, um atacante consegue descobrir quais emails existem
    if (!user || !(await validatePassword(password, user.passwordHash))) {
      return res.status(401).json({ error: 'Credenciais inválidas' });
    }

    // Payload que vai dentro dos tokens
    // Só o necessário — o token viaja em toda requisição
    const tokenPayload = { userId: user.id, email: user.email };

    const accessToken = generateAccessToken(tokenPayload);
    const refreshToken = generateRefreshToken(tokenPayload);

    // Salva o refresh token pra poder invalidar no logout
    saveRefreshToken(refreshToken);

    // Refresh token vai em cookie httpOnly (o browser envia automaticamente)
    // Access token vai no body — o frontend guarda em memória (não em localStorage!)
    res.cookie('refreshToken', refreshToken, REFRESH_COOKIE_OPTIONS);

    res.json({
      accessToken,
      user: { id: user.id, email: user.email },
    });
  } catch (error) {
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
}

// ─── Refresh ────────────────────────────────────────────────────────────────
//
// Essa rota é chamada quando o access token expira.
// O frontend detecta o 401 com code: 'TOKEN_EXPIRED',
// chama essa rota, recebe um novo access token, e repete a requisição original.

async function refresh(req, res) {
  try {
    // O refresh token vem do cookie (enviado automaticamente pelo browser)
    const refreshToken = req.cookies.refreshToken;

    if (!refreshToken) {
      return res.status(401).json({ error: 'Refresh token não encontrado' });
    }

    // Verifica se está na nossa lista de tokens válidos
    // (se o usuário fez logout, o token foi removido da lista)
    if (!isRefreshTokenValid(refreshToken)) {
      return res.status(401).json({ error: 'Refresh token inválido ou revogado' });
    }

    // Verifica a assinatura e expiração
    let decoded;
    try {
      decoded = verifyRefreshToken(refreshToken);
    } catch (error) {
      // Token expirado ou adulterado — limpa o cookie também
      deleteRefreshToken(refreshToken);
      res.clearCookie('refreshToken');
      return res.status(401).json({ error: 'Refresh token inválido' });
    }

    // Gera novos tokens (rotação de refresh token — boa prática de segurança)
    const tokenPayload = { userId: decoded.userId, email: decoded.email };
    const newAccessToken = generateAccessToken(tokenPayload);
    const newRefreshToken = generateRefreshToken(tokenPayload);

    // Invalida o refresh token antigo, salva o novo
    deleteRefreshToken(refreshToken);
    saveRefreshToken(newRefreshToken);

    res.cookie('refreshToken', newRefreshToken, REFRESH_COOKIE_OPTIONS);

    res.json({ accessToken: newAccessToken });
  } catch (error) {
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
}

// ─── Logout ─────────────────────────────────────────────────────────────────

async function logout(req, res) {
  try {
    const refreshToken = req.cookies.refreshToken;

    if (refreshToken) {
      // Remove da lista de tokens válidos → esse refresh token não servirá mais
      deleteRefreshToken(refreshToken);
    }

    // Limpa o cookie do browser
    res.clearCookie('refreshToken');

    res.json({ message: 'Logout realizado com sucesso' });
  } catch (error) {
    res.status(500).json({ error: 'Erro interno do servidor' });
  }
}

module.exports = { register, login, refresh, logout };
