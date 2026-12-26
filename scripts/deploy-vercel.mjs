// Publish only the files staged by CI. Project tokens cannot enumerate a team.
import { readdirSync, readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

const { VERCEL_TOKEN, VERCEL_PROJECT_ID, GITHUB_SHA } = process.env;
if (!VERCEL_TOKEN || !VERCEL_PROJECT_ID || !GITHUB_SHA) throw Error('Missing release configuration');

async function request(path, payload) {
  const res = await fetch('https://api.vercel.com/v13/deployments' + path, {
    method: payload ? 'POST' : 'GET',
    redirect: 'error',
    headers: { Authorization: 'Bearer ' + VERCEL_TOKEN, 'Content-Type': 'application/json' },
    body: payload && JSON.stringify(payload),
    signal: AbortSignal.timeout(60000),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    // Never echo raw API responses, project environment, or file contents.
    throw Error('Vercel HTTP ' + res.status + ': ' + (body.error?.code || 'request failed'));
  }
  return body;
}

function collect(dir = '') {
  return readdirSync(dir || '.', { withFileTypes: true }).flatMap(entry => {
    const file = dir + entry.name;
    if (entry.isDirectory()) return collect(file + '/');
    if (!entry.isFile() || entry.name.startsWith('.env')) throw Error('Unexpected release file');
    return [{ file, data: readFileSync(file, 'base64'), encoding: 'base64' }];
  });
}

const deployment = await request('', {
  name: 'packet-patrol',
  project: VERCEL_PROJECT_ID,
  target: 'production',
  files: collect(),
  projectSettings: { framework: null, outputDirectory: 'public' },
  meta: { sourceCommit: GITHUB_SHA },
});
if (!deployment.id || deployment.projectId !== VERCEL_PROJECT_ID) throw Error('Unexpected deployment');
console.log('Production deployment', deployment.id);
for (let attempt = 0; attempt < 90; attempt++) {
  await delay(5000);
  const result = await request('/' + encodeURIComponent(deployment.id));
  if (result.readyState === 'READY') {
    console.log('Production build ready');
    process.exit(0);
  }
  if (['ERROR', 'CANCELED'].includes(result.readyState)) throw Error('Vercel build failed');
}
throw Error('Timed out waiting for Vercel');
