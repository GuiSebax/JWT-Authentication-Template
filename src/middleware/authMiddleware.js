// src/middleware/authMiddleware.js
//
// PASSO 2: O middleware — essa é a parte que você mencionou
// "extrair o token da requisição e validar"
//
// Ele roda ANTES do controller em rotas protegidas.
// Se o token for inválido, a requisição morre aqui mesmo — o controller
// nem chega a ser chamado.
//
// Fluxo:
//   Request → [authMiddleware] → [controller] → Response
//                  ↓ (token inválido)
//               401 Unauthorized

const { verifyAccessToken } = require('../services/tokenService');

function authMiddleware(req, res, next) {
  // O token chega no header assim:
  // Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  const authHeader = req.headers['authorization'];

  if (!authHeader) {
    return res.status(401).json({ error: 'Token não fornecido' });
  }

  // Separamos "Bearer" do token em si
  // authHeader.split(' ') → ['Bearer', 'eyJ...']
  const [scheme, token] = authHeader.split(' ');

  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Formato de token inválido. Use: Bearer <token>' });
  }

  try {
    // verifyAccessToken lança exceção se o token for inválido ou expirado
    const decoded = verifyAccessToken(token);

    // decoded = { userId, email, iat, exp }
    // Guardamos no req pra o controller ter acesso
    req.user = decoded;

    // next() = "ok, pode continuar pro controller"
    next();
  } catch (error) {
    // TokenExpiredError: token válido mas expirou
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        error: 'Token expirado',
        code: 'TOKEN_EXPIRED', // o frontend usa isso pra saber que deve chamar /refresh
      });
    }

    // JsonWebTokenError: token adulterado ou malformado
    return res.status(401).json({ error: 'Token inválido' });
  }
}

module.exports = authMiddleware;
