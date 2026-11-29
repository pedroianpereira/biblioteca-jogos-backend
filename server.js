/**
 * server.js — Backend completo da Biblioteca de Jogos
 * Node.js + Express + Supabase | Porta padrão: 3000
 *
 * Seções:
 *   1. Configuração e validação do ambiente
 *   2. Cliente Supabase
 *   3. Middlewares globais (Helmet, CORS, JSON, CSRF, rate limit)
 *   4. Utilitários (erros, validação)
 *   5. Rotas de jogos (CRUD)
 *   6. Health check, 404 e tratamento centralizado de erros
 *   7. Exportação e servidor local (serve o React buildado em public/)
 */

// =====================================================================
// 1. CONFIGURAÇÃO E VALIDAÇÃO DO AMBIENTE
// =====================================================================
require('dotenv').config();

const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const { rateLimit } = require('express-rate-limit');
const { z } = require('zod');
const { createClient } = require('@supabase/supabase-js');

// Lê e LIMPA as variáveis (espaços, aspas e barra final causam "fetch failed")
function readEnv(name, { required = true } = {}) {
  const raw = process.env[name];
  const value = (raw || '').trim().replace(/^["']|["']$/g, '');
  if (required && !value) {
    throw new Error(`[config] Variável de ambiente ausente: ${name}`);
  }
  return value;
}

const SUPABASE_URL = readEnv('SUPABASE_URL').replace(/\/+$/, '').replace(/\/(rest|auth)\/v1$/, '');
const SUPABASE_SERVICE_ROLE_KEY = readEnv('SUPABASE_SERVICE_ROLE_KEY');
const NODE_ENV = readEnv('NODE_ENV', { required: false }) || 'development';
const IS_PROD = NODE_ENV === 'production';
const FRONTEND_ORIGINS = readEnv('FRONTEND_ORIGIN')
  .split(',')
  .map((o) => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

// Falha cedo e com mensagem clara se a URL estiver malformada
if (!/^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(SUPABASE_URL) && IS_PROD) {
  throw new Error(`[config] SUPABASE_URL inválida: "${SUPABASE_URL}". Formato esperado: https://SEU-PROJETO.supabase.co`);
}
if (IS_PROD && FRONTEND_ORIGINS.some((o) => o === '*' || !o.startsWith('https://'))) {
  throw new Error('[config] FRONTEND_ORIGIN deve ser um endereço https exato em produção (nunca "*").');
}

// =====================================================================
// 2. CLIENTE SUPABASE
// =====================================================================
// Cliente privilegiado (service role): ignora RLS. Fica SÓ no servidor.
// Como o app não tem login, o backend é o único que fala com o banco.
const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});

// =====================================================================
// 3. MIDDLEWARES GLOBAIS
// =====================================================================
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

// Helmet: cabeçalhos de segurança. imgSrc aceita https: porque as capas
// dos jogos são links de imagens hospedadas em outros sites.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'https:'],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"],
      },
    },
  })
);

// Bloqueia explicitamente origens não autorizadas (antes do CORS)
function isAllowedOrigin(origin) {
  if (!origin) return true; // mesma origem (GET), Postman, curl
  if (FRONTEND_ORIGINS.includes(origin)) return true;
  if (!IS_PROD && /^http:\/\/localhost:\d+$/.test(origin)) return true;
  return false;
}
app.use('/api', (req, res, next) => {
  const origin = req.get('Origin');
  if (!isAllowedOrigin(origin)) {
    return res.status(403).json({ error: 'Origem não autorizada', code: 'CORS_BLOCKED' });
  }
  next();
});

// CORS restritivo (nunca "*")
app.use(
  '/api',
  cors({
    origin: (origin, cb) => cb(null, isAllowedOrigin(origin) ? origin || false : false),
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
    maxAge: 600,
    optionsSuccessStatus: 204,
  })
);

app.use(express.json({ limit: '20kb' }));

// CSRF: requisições que alteram dados exigem o cabeçalho customizado.
app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.get('X-Requested-With') !== 'fetch') {
    return res.status(403).json({ error: 'Requisição bloqueada (CSRF)', code: 'CSRF' });
  }
  next();
});

// Rate limiting geral
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  handler: (req, res) =>
    res.status(429).json({ error: 'Muitas requisições. Tente novamente em alguns minutos.', code: 'RATE_LIMIT' }),
});
app.use('/api', apiLimiter);

// =====================================================================
// 4. UTILITÁRIOS
// =====================================================================
class HttpError extends Error {
  constructor(status, message, code, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

// Envolve rotas async para que erros caiam no handler central
const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// Converte erros do Supabase em respostas claras (NUNCA devolve "fetch failed" cru)
function fromSupabase(error, fallbackMessage = 'Erro ao processar a solicitação') {
  if (!error) return null;
  const msg = String(error.message || '');
  const code = error.code || '';
  if (msg.includes('fetch failed') || error.name === 'AuthRetryableFetchError' || error.status === 0) {
    console.error('[supabase] Falha de conexão:', msg, error.cause || '');
    return new HttpError(503, 'Banco de dados indisponível. Tente novamente em instantes.', 'SUPABASE_UNREACHABLE');
  }
  if (code === 'over_request_rate_limit' || error.status === 429) {
    return new HttpError(429, 'Muitas solicitações. Aguarde e tente novamente.', 'RATE_LIMIT');
  }
  if (code === '23505') return new HttpError(409, 'Registro duplicado.', 'DUPLICATE');
  if (code === '42501') return new HttpError(403, 'Operação não permitida.', 'FORBIDDEN');
  console.error('[supabase]', code, msg);
  return new HttpError(error.status && error.status < 500 ? error.status : 500, fallbackMessage, code || 'SUPABASE_ERROR');
}

// Valida com Zod; propriedades desconhecidas são DESCARTADAS
function validate(schema, data) {
  const result = schema.safeParse(data);
  if (!result.success) {
    const details = result.error.issues.map((i) => ({ field: i.path.join('.'), message: i.message }));
    throw new HttpError(400, 'Dados inválidos', 'VALIDATION', details);
  }
  return result.data;
}

const uuidSchema = z.string().uuid('ID inválido');

// Escapa curingas do LIKE (% _ \) para busca literal
const escapeLike = (s) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

// =====================================================================
// 5. ROTAS DE JOGOS (CRUD)
// =====================================================================
const GAME_COLUMNS = 'id, name, platform, cover_url, completed, created_at, updated_at';

// Capa: link http(s) opcional. String vazia vira null.
const coverField = z.preprocess(
  (v) => (typeof v === 'string' && v.trim() === '' ? null : v),
  z.string().trim().max(500, 'Link da capa muito longo').regex(/^https?:\/\/\S+$/i, 'A capa deve ser um link http(s)').nullable().optional()
);

const gameSchema = z.object({
  name: z.string().trim().min(1, 'Informe o nome do jogo').max(120),
  platform: z.string().trim().min(1, 'Informe a plataforma').max(60),
  cover_url: coverField,
  completed: z.boolean().default(false),
});

const listSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(50).default(12),
  status: z.enum(['todo', 'done']).optional(),
  search: z.string().trim().max(100).optional(),
});

// GET /api/games/summary — contadores (declarada ANTES de /api/games/:id)
app.get('/api/games/summary', asyncHandler(async (req, res) => {
  const count = (completed) => {
    let q = supabaseAdmin.from('games').select('id', { count: 'exact', head: true });
    if (completed !== undefined) q = q.eq('completed', completed);
    return q;
  };
  const [total, done] = await Promise.all([count(), count(true)]);
  for (const r of [total, done]) if (r.error) throw fromSupabase(r.error);
  res.json({ total: total.count, done: done.count, todo: total.count - done.count });
}));

// GET /api/games — lista paginada (pendentes primeiro, mais novos primeiro)
app.get('/api/games', asyncHandler(async (req, res) => {
  const q = validate(listSchema, req.query);
  const from = (q.page - 1) * q.pageSize;

  let query = supabaseAdmin.from('games').select(GAME_COLUMNS, { count: 'exact' });
  if (q.status === 'todo') query = query.eq('completed', false);
  if (q.status === 'done') query = query.eq('completed', true);
  if (q.search) query = query.ilike('name', `%${escapeLike(q.search)}%`);

  const { data, error, count } = await query
    .order('completed', { ascending: true })
    .order('created_at', { ascending: false })
    .range(from, from + q.pageSize - 1);
  if (error) throw fromSupabase(error);

  res.json({
    data,
    pagination: { page: q.page, pageSize: q.pageSize, total: count, totalPages: Math.ceil((count || 0) / q.pageSize) },
  });
}));

// GET /api/games/:id
app.get('/api/games/:id', asyncHandler(async (req, res) => {
  const id = validate(uuidSchema, req.params.id);
  const { data, error } = await supabaseAdmin.from('games').select(GAME_COLUMNS).eq('id', id).maybeSingle();
  if (error) throw fromSupabase(error);
  if (!data) throw new HttpError(404, 'Jogo não encontrado', 'NOT_FOUND');
  res.json({ data });
}));

// POST /api/games
app.post('/api/games', asyncHandler(async (req, res) => {
  const body = validate(gameSchema, req.body);
  const { data, error } = await supabaseAdmin
    .from('games')
    .insert({ ...body, cover_url: body.cover_url ?? null })
    .select(GAME_COLUMNS)
    .single();
  if (error) throw fromSupabase(error);
  res.status(201).json({ data });
}));

// PUT /api/games/:id — atualização completa
app.put('/api/games/:id', asyncHandler(async (req, res) => {
  const id = validate(uuidSchema, req.params.id);
  const body = validate(gameSchema, req.body);
  const { data, error } = await supabaseAdmin
    .from('games')
    .update({ ...body, cover_url: body.cover_url ?? null })
    .eq('id', id)
    .select(GAME_COLUMNS)
    .maybeSingle();
  if (error) throw fromSupabase(error);
  if (!data) throw new HttpError(404, 'Jogo não encontrado', 'NOT_FOUND');
  res.json({ data });
}));

// PATCH /api/games/:id/completed — marca/desmarca como concluído (só esse campo)
app.patch('/api/games/:id/completed', asyncHandler(async (req, res) => {
  const id = validate(uuidSchema, req.params.id);
  const { completed } = validate(z.object({ completed: z.boolean() }), req.body);
  const { data, error } = await supabaseAdmin
    .from('games')
    .update({ completed })
    .eq('id', id)
    .select(GAME_COLUMNS)
    .maybeSingle();
  if (error) throw fromSupabase(error);
  if (!data) throw new HttpError(404, 'Jogo não encontrado', 'NOT_FOUND');
  res.json({ data });
}));

// DELETE /api/games/:id
app.delete('/api/games/:id', asyncHandler(async (req, res) => {
  const id = validate(uuidSchema, req.params.id);
  const { data, error } = await supabaseAdmin.from('games').delete().eq('id', id).select('id').maybeSingle();
  if (error) throw fromSupabase(error);
  if (!data) throw new HttpError(404, 'Jogo não encontrado', 'NOT_FOUND');
  res.status(204).end();
}));

// =====================================================================
// 6. HEALTH CHECK, 404 E ERROS
// =====================================================================
// GET /api/health — confirma que o servidor alcança o Supabase
app.get('/api/health', asyncHandler(async (req, res) => {
  const started = Date.now();
  try {
    const r = await fetch(`${SUPABASE_URL}/auth/v1/health`, {
      headers: { apikey: SUPABASE_SERVICE_ROLE_KEY },
      signal: AbortSignal.timeout(5000),
    });
    res.status(r.ok ? 200 : 502).json({
      api: 'ok',
      supabase: r.ok ? 'ok' : `http ${r.status}`,
      ms: Date.now() - started,
      supabaseHost: new URL(SUPABASE_URL).host,
    });
  } catch (err) {
    console.error('[health] Supabase inacessível:', err.message, err.cause?.code || '');
    res.status(503).json({
      api: 'ok',
      supabase: 'inacessível',
      motivo: err.cause?.code || err.message,
      supabaseHost: new URL(SUPABASE_URL).host,
    });
  }
}));

app.use('/api', (req, res) => res.status(404).json({ error: 'Rota não encontrada', code: 'NOT_FOUND' }));

// Tratamento centralizado: nada de stack trace para o cliente
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'JSON inválido', code: 'BAD_JSON' });
  if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'Corpo da requisição muito grande', code: 'TOO_LARGE' });
  const status = err instanceof HttpError ? err.status : 500;
  if (status >= 500) console.error('[erro]', err);
  res.status(status).json({
    error: err instanceof HttpError ? err.message : 'Erro interno do servidor',
    code: err instanceof HttpError ? err.code : 'INTERNAL',
    ...(err?.details ? { details: err.details } : {}),
  });
});

// =====================================================================
// 7. EXPORTAÇÃO E SERVIDOR LOCAL
// =====================================================================
// O React buildado (npm run build) vai para public/ e é servido pelo Express
app.use(express.static(path.join(__dirname, 'public')));

module.exports = app;

if (require.main === module) {
  const PORT = Number(process.env.PORT) || 3000;
  app.listen(PORT, () => console.log(`Biblioteca de Jogos rodando em http://localhost:${PORT}`));
}
