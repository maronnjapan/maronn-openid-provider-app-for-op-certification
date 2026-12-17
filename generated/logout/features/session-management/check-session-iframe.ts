/**
 * The page of the check_session_iframe of OpenID Connect Session Management 1.0
 * (§3.2): an RP embeds it in a hidden iframe and posts it
 * "client_id session_state", and the page answers "changed" or "unchanged" by
 * recomputing session_state from the browser state cookie (browser-state.ts),
 * or "error".
 *
 * The page holds one inline script written in ES5 only (var, function, no let,
 * const, arrow function, template literal or class), so the JavaScript engine
 * of the OIDF Conformance Suite's browser (HtmlUnit) runs it too, and computes
 * SHA-256 itself rather than with crypto.subtle. Its hash is the one
 * computeSessionState() of session-state.ts computes on the server: the SHA-256
 * of the UTF-8 bytes of "client_id origin browser_state salt", in lowercase
 * hex. CHECK_SESSION_FUNCTIONS holds the functions of the script as they run in
 * the page, so the tests run the very same text.
 *
 * The script answers "error" (§3.1: the RP then MUST NOT re-authenticate with
 * prompt=none) to a message that is not "client_id session_state" with a
 * session_state of the form "hash.salt", to a message from an origin that is
 * not the origin of a redirect_uri of the client (the server tells it, at
 * GET <this page>/origin, and the script keeps each answer), and when it
 * cannot read the browser state cookie (a browser that blocks third-party
 * cookies, §5.1). It answers the origin of the message only.
 */
import { BROWSER_STATE_COOKIE_NAME } from './browser-state.js';

/**
 * The functions of the script of the page, in ES5: receive() is the listener
 * of the message event, and the others are what it calls. They are indented
 * as the body of the function of CHECK_SESSION_SCRIPT, so the function
 * catalog, which reads a template literal as code, does not take them for
 * functions of this module.
 */
export const CHECK_SESSION_FUNCTIONS = `
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  var COOKIE_NAME = '${BROWSER_STATE_COOKIE_NAME}';
  var verdicts = {};

  function utf8Bytes(text) {
    var bytes = [];
    for (var i = 0; i < text.length; i++) {
      var code = text.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
        var next = text.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
          i++;
        }
      }
      if (code >= 0xd800 && code <= 0xdfff) code = 0xfffd;
      if (code < 0x80) {
        bytes.push(code);
      } else if (code < 0x800) {
        bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      } else if (code < 0x10000) {
        bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
      } else {
        bytes.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
      }
    }
    return bytes;
  }

  function rotateRight(value, bits) {
    return (value >>> bits) | (value << (32 - bits));
  }

  function sha256Hex(text) {
    var bytes = utf8Bytes(text);
    var length = bytes.length;
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var w = [];
    var i;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    var high = Math.floor(length / 0x20000000);
    var low = (length * 8) >>> 0;
    bytes.push((high >>> 24) & 0xff, (high >>> 16) & 0xff, (high >>> 8) & 0xff, high & 0xff);
    bytes.push((low >>> 24) & 0xff, (low >>> 16) & 0xff, (low >>> 8) & 0xff, low & 0xff);
    for (var offset = 0; offset < bytes.length; offset += 64) {
      for (i = 0; i < 16; i++) {
        var at = offset + i * 4;
        w[i] = (bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3];
      }
      for (i = 16; i < 64; i++) {
        var s0 = rotateRight(w[i - 15], 7) ^ rotateRight(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotateRight(w[i - 2], 17) ^ rotateRight(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
      for (i = 0; i < 64; i++) {
        var t1 = (k + (rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        var t2 = ((rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        k = g;
        g = f;
        f = e;
        e = (d + t1) | 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0;
      h[1] = (h[1] + b) | 0;
      h[2] = (h[2] + c) | 0;
      h[3] = (h[3] + d) | 0;
      h[4] = (h[4] + e) | 0;
      h[5] = (h[5] + f) | 0;
      h[6] = (h[6] + g) | 0;
      h[7] = (h[7] + k) | 0;
    }
    var hex = '';
    for (i = 0; i < 8; i++) hex += ('00000000' + (h[i] >>> 0).toString(16)).slice(-8);
    return hex;
  }

  function readCookie(name) {
    var cookies = document.cookie ? document.cookie.split(';') : [];
    for (var i = 0; i < cookies.length; i++) {
      var cookie = cookies[i];
      while (cookie.charAt(0) === ' ') cookie = cookie.substring(1);
      if (cookie.substring(0, name.length + 1) === name + '=') return cookie.substring(name.length + 1);
    }
    return null;
  }

  function originCheckUrl(clientId, origin) {
    var path = window.location.pathname;
    if (path.charAt(path.length - 1) === '/') path = path.substring(0, path.length - 1);
    return path + '/origin?client_id=' + encodeURIComponent(clientId) + '&origin=' + encodeURIComponent(origin);
  }

  function checkOrigin(clientId, origin, callback) {
    var key = origin + ' ' + clientId;
    if (Object.prototype.hasOwnProperty.call(verdicts, key)) {
      callback(verdicts[key]);
      return;
    }
    var request = new XMLHttpRequest();
    request.onreadystatechange = function () {
      if (request.readyState !== 4) return;
      if (request.status === 204 || request.status === 403) verdicts[key] = request.status === 204;
      callback(request.status === 204);
    };
    request.open('GET', originCheckUrl(clientId, origin), true);
    request.send();
  }

  function reply(e, stat) {
    if (!e.source) return;
    try {
      e.source.postMessage(stat, e.origin);
    } catch (ignored) {
      return;
    }
  }

  function receive(e) {
    var data = e.data;
    var space = typeof data === 'string' ? data.lastIndexOf(' ') : -1;
    var clientId = space > 0 ? data.substring(0, space) : '';
    var sessionState = space > 0 ? data.substring(space + 1) : '';
    var dot = sessionState.indexOf('.');
    if (space <= 0 || dot <= 0 || dot === sessionState.length - 1 || sessionState.indexOf('.', dot + 1) !== -1) {
      reply(e, 'error');
      return;
    }
    var salt = sessionState.substring(dot + 1);
    var origin = e.origin;
    checkOrigin(clientId, origin, function (expected) {
      if (!expected) {
        reply(e, 'error');
        return;
      }
      var browserState = readCookie(COOKIE_NAME);
      if (browserState === null) {
        reply(e, 'error');
        return;
      }
      var computed = sha256Hex(clientId + ' ' + origin + ' ' + browserState + ' ' + salt) + '.' + salt;
      reply(e, computed === sessionState ? 'unchanged' : 'changed');
    });
  }
`;

/** The script of the page: the functions in a scope of their own, and receive() as the listener of the message event. */
export const CHECK_SESSION_SCRIPT = `(function () {
  'use strict';
${CHECK_SESSION_FUNCTIONS}
  window.addEventListener('message', receive, false);
}());`;

/** The HTML of the page of the check_session_iframe: the script and nothing else to show. */
export const CHECK_SESSION_PAGE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>check_session_iframe</title>
</head>
<body>
<script>
${CHECK_SESSION_SCRIPT}
</script>
</body>
</html>
`;
