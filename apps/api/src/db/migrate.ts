import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { migrate } from 'drizzle-orm/postgres-js/migrator';
import type { AppDatabase } from './client.js';

const currentDir = dirname(fileURLToPath(import.meta.url));
export const MIGRATIONS_FOLDER = resolve(currentDir, '../../drizzle');

/**
 * Programmatically applies all pending Drizzle SQL migrations against Postgres 16
 * (used on API boot and inside Vitest integration test suites; CLI uses `drizzle-kit migrate`).
 */
export const runMigrations = async (db: AppDatabase): Promise<void> => {
  await migrate(db, { migrationsFolder: MIGRATIONS_FOLDER });
};
