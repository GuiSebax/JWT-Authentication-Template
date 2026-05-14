// src/app.js
//
// PASSO 5: Montando o servidor
//
// Nada de especial aqui — só o setup padrão do Express
// com os middlewares necessários pra auth funcionar.

require('dotenv').config();

const express = require('express');
const cookieParser = require('cookie-parser');
const routes = require('./routes');

const app = express();

// ─── Middlewares globais ────────────────────────────────────────────────────

// Faz o Express entender JSON no body das requisições
app.use(express.json());

// Faz o Express conseguir ler cookies
// Necessário pra req.cookies.refreshToken funcionar no authController
app.use(cookieParser());

// ─── Rotas ─────────────────────────────────────────────────────────────────
app.use('/api', routes);

// ─── Health check ───────────────────────────────────────────────────────────
app.get('/health', (req, res) => res.json({ status: 'ok' }));

// ─── 404 handler ────────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: 'Rota não encontrada' });
});

// ─── Error handler global ───────────────────────────────────────────────────
// Erros não tratados chegam aqui
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Erro interno do servidor' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 API rodando em http://localhost:${PORT}`);
  console.log('\nRotas disponíveis:');
  console.log('  POST /api/auth/register');
  console.log('  POST /api/auth/login');
  console.log('  POST /api/auth/refresh');
  console.log('  POST /api/auth/logout');
  console.log('  GET  /api/profile     [protegida]');
  console.log('  GET  /api/dashboard   [protegida]');
});

module.exports = app;
