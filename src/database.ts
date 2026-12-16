import type { Context } from 'hono';
import type { SqlDatabase, SqlStatement } from '../generated/oidc/db/database.js';

export function createDatabase(c: Context): SqlDatabase {
  const d1 = c.env.DB as D1Database;
  return {
    async all<Row>(statement: SqlStatement): Promise<Row[]> {
      const result = await d1.prepare(statement.sql).bind(...statement.params).all<Row>();
      return result.results;
    },
    async run(statement: SqlStatement) {
      const result = await d1.prepare(statement.sql).bind(...statement.params).run();
      return { changes: result.meta.changes };
    },
  };
}
