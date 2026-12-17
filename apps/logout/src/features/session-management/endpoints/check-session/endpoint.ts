import { defineEndpoint } from '../../../../endpoints/step.js';

/**
 * RP のページに埋め込まれる check_session_iframe のページを返し、そのページのスクリプトに、メッセージの送り主がクライアントの redirect_uri のオリジンかを答える。
 *
 * GET `/session/check` はページを返し、GET `/session/check/origin` は、オリジンが一致すれば 204 を、一致しなければ 403 を返す。
 * どちらの応答も保存させない（`Cache-Control: no-store`）。
 *
 * `--enable session-management` を付けて生成したときだけ含まれる。
 *
 * @spec OpenID Connect Session Management 1.0 §3.2
 */
export const endpoint = defineEndpoint({
  id: 'check-session',
  order: 175,
  label: 'check_session_iframe',
  path: '/session/check',
  methods: ['GET'],
  layer: 'browser',
  group: { id: 'session-management', label: 'Session Management 1.0' },
  spec: 'OpenID Connect Session Management 1.0 §3.2',
  feature: 'session-management',
  rearrangeable: false,
  // Defined before the first step: the values the page took out of the request (request.ts of the feature).
  initial: ['input'],
  steps: [
    'render-check-session-page',
    'check-message-origin',
  ],
  edges: {
    chain: false,
    extra: [
      { from: 'render-check-session-page', to: 'check-message-origin', label: 'iframe のスクリプトが尋ねる', kind: 'flow' },
    ],
  },
  journeys: [
    { from: 'authorize', to: 'check-session', label: 'session_state', kind: 'flow', order: 175 },
  ],
});
