import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { type PostgresJsDatabase, drizzle } from 'drizzle-orm/postgres-js';
import postgres, { type Sql } from 'postgres';
import * as schema from './schema.js';

export type AppDatabase = PostgresJsDatabase<typeof schema> & {
  $client: Sql;
};

let envLoaded = false;

/**
 * Loads root `.env` automatically in local dev/test when `DATABASE_URL` is not already injected
 * (e.g., GitHub Actions CI sets `DATABASE_URL` directly via service container env).
 */
export const ensureEnvLoaded = (): void => {
  if (envLoaded) return;
  envLoaded = true;

  if (process.env.DATABASE_URL || typeof process.loadEnvFile !== 'function') {
    return;
  }

  const candidatePaths = [resolve(process.cwd(), '.env'), resolve(process.cwd(), '../../.env')];
  for (const envPath of candidatePaths) {
    if (existsSync(envPath)) {
      process.loadEnvFile(envPath);
      return;
    }
  }
};

export interface CreateDatabaseOptions {
  connectionString?: string;
  maxConnections?: number;
}

export const createDatabase = (options: CreateDatabaseOptions = {}): AppDatabase => {
  ensureEnvLoaded();
  const connectionString = options.connectionString ?? process.env.DATABASE_URL;

  if (!connectionString) {
    throw new Error('DATABASE_URL is required to initialize the Postgres 16 connection pool.');
  }

  const sqlClient = postgres(connectionString, {
    max: options.maxConnections ?? 10,
    idle_timeout: 20,
    connect_timeout: 10,
    onnotice: () => {
      // Suppress noisy IF NOT EXISTS notices during idempotent extension/migration setup
    },
  });

  return drizzle(sqlClient, { schema });
};
