// Password gate for the whole site. The browser shows its own sign-in box;
// any username works, only the password is checked.
// Only a SHA-256 fingerprint of the password is stored here, never the password itself.
// To change it without editing code, set SITE_PASSWORD in the Vercel project's environment variables.
import { next } from '@vercel/functions';

const PASSWORD_SHA256 = 'd533cc2c488d78576f7c15d0a83a414bebea9a623fe835dc9062d2fd09f4fb0b';

async function sha256(text) {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function challenge() {
  return new Response('Password required.', {
    status: 401,
    headers: {
      'WWW-Authenticate': 'Basic realm="Suma Ventures", charset="UTF-8"',
      'Cache-Control': 'no-store',
      'X-Robots-Tag': 'noindex, nofollow',
    },
  });
}

export default async function middleware(request) {
  const header = request.headers.get('authorization') || '';
  if (!header.startsWith('Basic ')) return challenge();

  let supplied = '';
  try {
    const decoded = atob(header.slice(6));
    supplied = decoded.slice(decoded.indexOf(':') + 1);
  } catch {
    return challenge();
  }

  const override = process.env.SITE_PASSWORD;
  const expected = override ? await sha256(override) : PASSWORD_SHA256;
  if ((await sha256(supplied)) !== expected) return challenge();

  return next();
}
