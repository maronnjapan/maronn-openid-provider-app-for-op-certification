import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { Miniflare } from 'miniflare';
import { unstable_splitSqlQuery } from 'wrangler';
import { planCounts, type DeployTarget } from './deploy.js';
import type { Material } from './material.js';
import { createPlans, seedSql } from './plans.js';
import { probe } from './verify.js';

/** Boot the bundle produced by cf deploy --dry-run with a fresh local D1. */
export async function smokeTest(target: DeployTarget, material: Material) {
  const output = '.cloudflare/output/v1/workers/default/';
  const worker = JSON.parse(readFileSync(output + 'worker.config.json', 'utf8'));
  const { issuer, mtls, name, profile, uuid } = target;
  assert.equal(worker.name, name);
  assert.equal(worker.workersDev, false);
  assert.equal(worker.previewUrls, false);
  assert.deepEqual(worker.domains, [new URL(issuer).hostname, ...(mtls ? [new URL(mtls).hostname] : [])]);
  assert.equal(worker.env.DB.id, uuid);
  assert.equal(worker.env.DB.name, name);
  assert.equal(worker.env.ISSUER.value, issuer);
  assert.equal(worker.env.MTLS_ORIGIN?.value, mtls);
  assert.equal(worker.env.SIGNING_KEY.type, 'secret');
  if (mtls) assert.equal(worker.env.DPOP_NONCE_SECRET.type, 'secret');

  const { mainModule } = worker.manifest;
  const modulesRoot = resolve(output, 'bundle');
  const mf = new Miniflare({
    cf: false,
    workers: [{ config: {
      name, compatibilityDate: worker.compatibilityDate,
      manifest: {
        mainModule, modulesRoot,
        modules: { [mainModule]: { type: 'esm', contents: readFileSync(resolve(modulesRoot, mainModule), 'utf8') } },
      },
      env: {
        ...worker.env,
        SIGNING_KEY: { type: 'text', value: JSON.stringify(material.signing) },
        ...(mtls ? { DPOP_NONCE_SECRET: { type: 'text', value: material.nonce } } : {}),
      },
    } }],
  });
  try {
    const db = await mf.getD1Database('DB');
    const execute = (sql: string) => db.batch(unstable_splitSqlQuery(sql).map(s => db.prepare(s)));
    for (const migration of readdirSync('migrations').filter(file => file.endsWith('.sql')).sort()) {
      await execute(readFileSync('migrations/' + migration, 'utf8'));
    }
    const { clients, plans } = await createPlans(target, material, async id => ({
      id, subject: 'CN=' + id, key: '', cert: '', expires: '2099-01-01',
    }));
    assert.equal(plans.length, planCounts[profile]);
    await execute(await seedSql(clients, material));

    // Exercise the same probes as a deployment. Only the edge's TLS result is simulated.
    await probe(target, material, async (request, cert) => {
      const response = await mf.dispatchFetch(request.url, {
        method: request.method, headers: Object.fromEntries(request.headers), redirect: 'manual',
        body: request.body ? await request.text() : undefined,
        cf: cert ? { tlsClientAuth: {
          certPresented: '1', certVerified: 'SUCCESS', certRevoked: '0',
          certSubjectDNRFC2253: cert.subject,
          certFingerprintSHA256: createHash('sha256').update(cert.id).digest('hex'),
        } } as IncomingRequestCfProperties : undefined,
      });
      return new Response(await response.text(), { status: response.status });
    });
    console.log('  ' + profile + ' started locally and passed deployment probes');
  } finally {
    await mf.dispose();
  }
}
