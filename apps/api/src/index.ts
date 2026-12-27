import { serve } from '@hono/node-server';
import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 8787);
const app = createApp();

const server = serve(
  {
    fetch: app.fetch,
    port,
  },
  (info) => {
    console.info(
      JSON.stringify({
        level: 'info',
        msg: 'chirp160-api listening',
        port: info.port,
      }),
    );
  },
);

function shutdown(signal: string): void {
  console.info(JSON.stringify({ level: 'info', msg: 'shutting down gracefully', signal }));
  server.close(() => {
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
