import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { seal, unseal, type DeploymentCredentials, type ClientCertificate } from './credentials.js';
import { ScriptError } from './log.js';

export interface Zone {
  name: string;
  id: string;
  account: { id: string };
}
type Database = { uuid: string; name: string };
type ApiResult<T> = { success: boolean; result: T; errors?: { code: number }[]; result_info?: { total_pages: number } };
export type Api = <T>(path: string, method?: string, body?: unknown) => Promise<T>;

export function cloudflare(token: string): Api {
  return async function request<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
    const response = await fetch('https://api.cloudflare.com/client/v4' + path, {
      method, redirect: 'error',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(30000),
    });
    const data = await response.json() as ApiResult<T>;
    if (!response.ok || !data.success) {
      const codes = data.errors?.map(e => e.code).join(', ');
      throw new ScriptError('Cloudflare ' + method + ' ' + path + ' HTTP ' + response.status + ' (' + codes + ')');
    }
    if ((data.result_info?.total_pages ?? 0) > 1) {
      throw new ScriptError('候補が多いため、トークンの対象ゾーンを絞ってください。');
    }
    return data.result;
  };
}

export async function selectZone(api: Api, name?: string) {
  const query = new URLSearchParams({ status: 'active', per_page: '50' });
  if (name) query.set('name', name);
  const zones = await api<Zone[]>('/zones?' + query);
  if (zones.length !== 1 || (name && zones[0].name !== name)) {
    throw new ScriptError('有効なゾーンを一つだけ選べるトークンを使うか、CLOUDFLARE_ZONE を指定してください。');
  }
  return zones[0];
}

export async function database(api: Api, zone: Zone, name: string, readOnly: boolean) {
  const path = '/accounts/' + zone.account.id + '/d1/database';
  const matches = await api<Database[]>(path + '?name=' + encodeURIComponent(name));
  const existing = matches.find(db => db.name === name);
  if (existing) return existing.uuid;
  if (readOnly) throw new ScriptError(name + ' がありません。先に deploy を実行してください。');
  return (await api<Database>(path, 'POST', { name })).uuid;
}

/** Send the seed in the HTTPS body. cf d1 query --sql would expose it in process arguments. */
export async function seedDatabase(api: Api, zone: Zone, uuid: string, sql: string) {
  const rows = await api<Array<{ success: boolean }>>(
    '/accounts/' + zone.account.id + '/d1/database/' + uuid + '/query', 'POST', { sql },
  );
  if (!rows.length || rows.some(row => !row.success)) throw new ScriptError('D1 の初期データ登録に失敗しました。');
}

/** Store only authenticated ciphertext. Each profile uses its own database. */
export function credentialBackup(api: Api, zone: Zone, { uuid, name }: Database, key: string) {
  const context = [zone.account.id, zone.id, name].join('/');
  const query = async (sql: string, params: string[] = []) => {
    const rows = await api<Array<{ success: boolean; results: Array<{ payload: string }> }>>(
      '/accounts/' + zone.account.id + '/d1/database/' + uuid + '/query', 'POST', { sql, params },
    );
    if (!rows[0]?.success) throw new ScriptError('D1 の設定の読み書きに失敗しました。');
    return rows[0].results;
  };
  return {
    async load() {
      const ciphertext = (await query('SELECT payload FROM certification_state WHERE id = 1'))[0]?.payload;
      if (ciphertext === undefined) return undefined;
      try {
        return unseal(ciphertext, key, context);
      } catch {
        throw new ScriptError(name + ' の保存済み設定を復号できません。初回と同じ OP_STATE_KEY またはトークンが必要です。');
      }
    },
    async save(credentials: DeploymentCredentials) {
      const ciphertext = seal(credentials, key, context);
      await query('INSERT INTO certification_state (id, payload) VALUES (1, ?) ON CONFLICT (id) DO UPDATE SET payload=excluded.payload', [ciphertext]);
    },
  };
}

/** Cloudflare signs the CSR. Only the suite receives the corresponding private key. */
export async function issueCertificate(api: Api, zone: Zone, clientId: string): Promise<ClientCertificate> {
  const cn = 'maronn-' + randomUUID();
  const directory = mkdtempSync(join(tmpdir(), 'oidc-csr-'));
  const file = join(directory, 'tls.key');
  let key: string;
  let csr: string;
  try {
    csr = execFileSync('openssl', ['req', '-new', '-newkey', 'rsa:2048', '-sha256', '-nodes',
      '-keyout', file, '-subj', '/CN=' + cn], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    key = readFileSync(file, 'utf8');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
  const result = await api<{ certificate: string; id: string; expires_on: string }>(
    '/zones/' + zone.id + '/client_certificates', 'POST', { csr, validity_days: 365 },
  );
  // Read the issued name for static registration. Only the edge verifies the TLS peer.
  const subject = execFileSync('openssl', ['x509', '-noout', '-subject', '-nameopt', 'RFC2253'],
    { input: result.certificate, encoding: 'utf8' }).trim().replace(/^subject=\s*/, '');
  if (!subject.includes('CN=' + cn) || !Number.isFinite(Date.parse(result.expires_on))) {
    throw new ScriptError(clientId + ' に発行された証明書の登録情報が不正です。');
  }
  return { id: result.id, cert: result.certificate, key, subject, expires: result.expires_on };
}

/** This endpoint replaces the entire set. Preserve other Cloudflare-managed CA users. */
export async function enableMtls(api: Api, zone: Zone, hosts: string[]) {
  const path = '/zones/' + zone.id + '/certificate_authorities/hostname_associations';
  type Associations = { hostnames: string[] | null };
  const existing = (await api<Associations>(path)).hostnames ?? [];
  const hostnames = [...new Set([...existing, ...hosts])];
  if (hostnames.length === existing.length) return;
  await api(path, 'PUT', { hostnames });
  const applied = (await api<Associations>(path)).hostnames ?? [];
  if (hostnames.some(host => !applied.includes(host))) throw new ScriptError('mTLS のホスト設定を確認できません。');
}

const ciphers = [
  'ECDHE-ECDSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-ECDSA-AES256-GCM-SHA384', 'ECDHE-RSA-AES256-GCM-SHA384',
];

/** FAPI 2.0 §5.2. Check before creating resources, without per-host ACM calls. */
export async function ensureFapiTls(api: Api, zone: Zone, tls13Zone?: string): Promise<'1.3' | '1.2'> {
  const enable = tls13Zone !== undefined;
  if (enable && tls13Zone !== zone.name) {
    throw new ScriptError('--tls13-zone が公開対象のゾーン名と一致しません。TLS 設定は変更していません。');
  }
  const base = '/zones/' + zone.id + '/settings/';
  async function read(setting: string) {
    return (await api<{ value: string }>(base + setting)).value;
  }
  async function update(setting: 'min_tls_version' | 'tls_1_3', value: string) {
    await api(base + setting, 'PATCH', { value });
    if (await read(setting) !== value) throw new ScriptError(setting + ' の変更を確認できません。再確認してから再実行してください。');
  }

  const minimum = await read('min_tls_version');
  if (!['1.0', '1.1', '1.2', '1.3'].includes(minimum)) {
    throw new ScriptError('Cloudflare の Minimum TLS Version を確認できません。');
  }
  if (enable || minimum === '1.3') {
    const tls13 = await read('tls_1_3');
    if (!['on', 'off', 'zrt'].includes(tls13)) throw new ScriptError('Cloudflare の TLS 1.3 設定を確認できません。');
    if (enable) {
      console.log(zone.name + ' 全体の変更前の設定: tls_1_3=' + tls13 + ', min_tls_version=' + minimum);
      // Confirm TLS 1.3 is available before refusing all earlier clients.
      if (tls13 === 'off') await update('tls_1_3', 'on');
      if (minimum !== '1.3') await update('min_tls_version', '1.3');
      return '1.3';
    }
    if (tls13 !== 'off') return '1.3';
  } else if (minimum === '1.2') {
    const { value } = await api<{ value: string[] }>(base + 'ciphers');
    if (Array.isArray(value) && value.length && value.every(c => ciphers.includes(c))) return '1.2';
  }
  throw new ScriptError(zone.name + ' の TLS 設定が FAPI の条件を満たしていません。' +
    '試験専用ゾーンで TLS 1.3 を有効にし、Minimum TLS Version を 1.3 にしてください。' +
    'Actions では対象ゾーン全体の変更を許可する場合のみ tls13_zone を指定してください。');
}
