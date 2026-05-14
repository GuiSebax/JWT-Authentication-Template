// src/routes/index.js
//
// PASSO 4: Definindo as rotas
//
// Aqui você vê claramente quais rotas são públicas e quais são protegidas.
// O authMiddleware é aplicado só nas rotas que precisam de autenticação.

const express = require('express');
const router = express.Router();

const authController = require('../controllers/authController');
const authMiddleware = require('../middleware/authMiddleware');

// ─── Rotas públicas (não precisam de token) ────────────────────────────────
router.post('/auth/register', authController.register);
router.post('/auth/login', authController.login);
router.post('/auth/refresh', authController.refresh);
router.post('/auth/logout', authController.logout);

// ─── Rotas protegidas ──────────────────────────────────────────────────────
//
// authMiddleware é passado como segundo argumento — ele roda antes do controller.
// Se o token for inválido, o middleware retorna 401 e o controller nunca roda.
//
// Você pode aplicar o middleware de três formas:
//
// 1. Por rota (como abaixo) — mais granular
// 2. Por grupo de rotas: router.use('/admin', authMiddleware, adminRoutes)
// 3. Global: app.use(authMiddleware) — protege tudo (raramente o que você quer)

router.get('/profile', authMiddleware, (req, res) => {
  // req.user foi preenchido pelo authMiddleware
  // { userId, email, iat, exp }
  res.json({
    message: 'Dados do perfil',
    user: req.user,
  });
});

router.get('/dashboard', authMiddleware, (req, res) => {
  res.json({
    message: `Bem-vindo ao dashboard, ${req.user.email}!`,
    data: {
      stats: { posts: 42, followers: 1337 },
    },
  });
});

module.exports = router;
