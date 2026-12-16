import { Hono } from 'hono';
import type { Env } from './env.js';

export type App = Hono<{ Bindings: Env }>;

/** Only the issuer and the explicitly provisioned mTLS alias can reach the OP. */
export function worker(setup: (app: App, env: Env) => void) {
  const apps = new WeakMap<Env, App>();
  return {
    fetch(request: Request, env: Env) {
      const url = new URL(request.url);
      if (url.origin !== env.ISSUER && url.origin !== env.MTLS_ORIGIN) return new Response(null, { status: 404 });
      let app = apps.get(env);
      if (!app) {
        app = new Hono<{ Bindings: Env }>();
        app.onError((_error, c) => c.json({ error: 'server_error' }, 500));
        app.use('*', async (c, next) => {
          await next();
          if (new URL(c.req.url).protocol === 'https:') c.header('Strict-Transport-Security', 'max-age=31536000');
          c.header('Referrer-Policy', 'no-referrer');
        });
        setup(app, env);
        app.get('/', c => c.text('maronn OpenID Provider · Certification'));
        apps.set(env, app);
      }
      return app.fetch(request, env);
    },
  };
}
