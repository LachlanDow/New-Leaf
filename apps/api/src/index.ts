import { serve } from '@hono/node-server';
import { createApp } from './app.js';
import { loadConfig } from './config.js';
import { createDatabase } from './db/client.js';
import { runMigrations } from './db/migrate.js';

const config = loadConfig();
const db = createDatabase();

await runMigrations(db);

const port = Number(process.env.PORT ?? 8787);
const app = createApp({ db, config });

const server = serve({ fetch: app.fetch, port }, (info) => {
  console.info(
    JSON.stringify({
      level: 'info',
      msg: 'newleaf-api listening',
      port: info.port,
    }),
  );
});

const shutdown = (signal: string): void => {
  console.info(JSON.stringify({ level: 'info', msg: 'shutting down gracefully', signal }));
  server.close(() => {
    db.$client.end().finally(() => {
      process.exit(0);
    });
  });
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
