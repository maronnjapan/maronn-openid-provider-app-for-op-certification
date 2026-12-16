import { readFileSync, readdirSync } from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';

export function migrate(db: DatabaseSync, populated = false, beforeSplit?: () => void) {
  for (const name of readdirSync('migrations').sort()) {
    if (name === '0005_par_and_dynamic_clients.sql') beforeSplit?.();
    db.exec(readFileSync('migrations/' + name, 'utf8'));
    if (populated && name.startsWith('0001')) db.exec(`
      INSERT INTO clients(id, client_type) VALUES ('existing', 'confidential');
      INSERT INTO client_auths VALUES ('a', 'existing', 'client_secret_basic');
      INSERT INTO client_secrets VALUES ('a', 'client_secret_basic', 'old-hash');
    `);
  }
}

export function database(db: DatabaseSync) {
  return {
    prepare(sql: string) {
      const query = db.prepare(sql);
      return {
        bind(...args: (string | number | null)[]) {
          return {
            async all() { return { results: query.all(...args) }; },
            async run() { return { meta: query.run(...args) }; },
          };
        },
      };
    },
  } as unknown as D1Database;
}
