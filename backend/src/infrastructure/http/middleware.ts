import type { AuthService } from '../../application/AuthService.ts';
import { AppError } from '../../domain/errors.ts';
import type { Ctx, Middleware } from './Router.ts';

async function resolveAuth(auth: AuthService, ctx: Ctx) {
  const header = ctx.headers.authorization ?? '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  const userAgent = typeof ctx.headers['user-agent'] === 'string' ? ctx.headers['user-agent'] : '';
  return token ? auth.authenticate(token, { ip: ctx.ip, userAgent }) : null;
}

/** Requires `Authorization: Bearer <jwt>`; puts the verified user on the context. */
export const requireAuth = (auth: AuthService): Middleware => (next) => async (ctx) => {
  const a = await resolveAuth(auth, ctx);
  if (!a) throw new AppError(401, 'unauthenticated', 'Please log in.');
  return next({ ...ctx, auth: a });
};

/** Attaches verified user to context if a valid Bearer token is provided, without blocking visitors. */
export const optionalAuth = (auth: AuthService): Middleware => (next) => async (ctx) => {
  const a = await resolveAuth(auth, ctx);
  return next(a ? { ...ctx, auth: a } : ctx);
};

export const requireAdmin: Middleware = (next) => async (ctx) => {
  if (ctx.auth?.user.role !== 'admin') throw new AppError(403, 'forbidden', 'Administrators only.');
  return next(ctx);
};
