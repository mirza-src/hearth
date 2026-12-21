import { test, expect, type Page } from '@playwright/test';
import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';

interface LaunchedServer {
  proc: ChildProcess;
  baseUrl: string;
  hostUrl: string;
}

async function startLanLens(): Promise<LaunchedServer> {
  const binPath = path.resolve(process.cwd(), '../bin/lanlens');
  const proc = spawn(binPath, ['--ephemeral-tls', '--bind', '127.0.0.1', '--port', '0'], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  const hostUrl = await new Promise<string>((resolve, reject) => {
    let out = '';
    const timer = setTimeout(() => reject(new Error(`Timed out waiting for LanLens banner:\n${out}`)), 8000);
    proc.stdout?.on('data', (chunk) => {
      out += String(chunk);
      const match = out.match(/Host TV \/ Admin\s*:\s*(https:\/\/127\.0\.0\.1:\d+\/#host=[0-9a-f]+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    proc.stderr?.on('data', (chunk) => {
      out += String(chunk);
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`LanLens exited early (${code}):\n${out}`));
    });
  });

  const u = new URL(hostUrl);
  return { proc, baseUrl: u.origin, hostUrl };
}

function trackExternalRequests(page: Page, externalHits: string[]): void {
  page.on('request', (req) => {
    const raw = req.url();
    if (raw.startsWith('data:') || raw.startsWith('blob:')) return;
    try {
      const host = new URL(raw).hostname;
      if (host !== '127.0.0.1' && host !== 'localhost') {
        externalHits.push(raw);
      }
    } catch {
      // Ignore non-URL schemes.
    }
  });
}

async function assertZeroStorage(page: Page): Promise<void> {
  const state = await page.evaluate(() => ({
    local: localStorage.length,
    session: sessionStorage.length,
    cookie: document.cookie,
  }));
  expect(state.local).toBe(0);
  expect(state.session).toBe(0);
  expect(state.cookie).toBe('');
}

test('zero-cloud, zero-storage, access control, live E2EE stream, and panic kill-all', async ({
  browser,
}) => {
  const server = await startLanLens();
  const externalHits: string[] = [];

  try {
    const hostCtx = await browser.newContext({ ignoreHTTPSErrors: true });
    const camCtx = await browser.newContext({ ignoreHTTPSErrors: true });
    const attackerCtx = await browser.newContext({ ignoreHTTPSErrors: true });

    const hostPage = await hostCtx.newPage();
    const camPage = await camCtx.newPage();
    const attackerPage = await attackerCtx.newPage();

    trackExternalRequests(hostPage, externalHits);
    trackExternalRequests(camPage, externalHits);
    trackExternalRequests(attackerPage, externalHits);

    // 1. Strict access control: unauthenticated viewer cannot hit host admin or pair with wrong code.
    await attackerPage.goto(server.baseUrl);
    const adminStatus = await attackerPage.evaluate(async () => {
      const res = await fetch('/api/host/devices');
      return res.status;
    });
    expect(adminStatus).toBe(403);

    const wsClosed = await attackerPage.evaluate(async () => {
      return await new Promise<boolean>((resolve) => {
        const ws = new WebSocket(`wss://${location.host}/ws`);
        ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token: 'bogus' }));
        ws.onclose = () => resolve(true);
        setTimeout(() => resolve(false), 3000);
      });
    });
    expect(wsClosed).toBe(true);

    await attackerPage.getByTestId('pair-code-input').fill('BAD0-CODE');
    await attackerPage.getByTestId('pair-submit-btn').click();
    await expect(attackerPage.locator('.error-banner')).toContainText(/invalid|expired/i);

    // 2. Host PC opens loopback URL, generates pairing code for Camera Mirror role.
    await hostPage.goto(server.hostUrl);
    await expect(hostPage.getByTestId('empty-pair-btn')).toBeVisible();
    // Host secret fragment must be stripped from URL immediately.
    expect(hostPage.url()).not.toContain('#host=');

    await hostPage.getByTestId('open-admin-btn').click();
    await hostPage.getByTestId('invite-role-select').selectOption('camera');
    await hostPage.getByTestId('generate-invite-btn').click();
    const pairCode = (await hostPage.getByTestId('generated-pair-code').textContent())?.trim() ?? '';
    expect(pairCode).toMatch(/^[0-9A-Z]{4}-[0-9A-Z]{4}$/);

    // 3. Camera Mirror device submits pairing code and waits for approval.
    await camPage.goto(server.baseUrl);
    await camPage.getByTestId('pair-code-input').fill(pairCode);
    await camPage.getByTestId('device-name-input').fill('Kitchen Cam');
    await camPage.getByTestId('pair-submit-btn').click();
    await expect(camPage.getByTestId('pairing-sas-hex')).toBeVisible();
    const camPairHex = (await camPage.getByTestId('pairing-sas-hex').textContent()) ?? '';

    // 4. Host sees pending approval with matching SAS fingerprint and approves.
    await expect(hostPage.getByTestId('pending-device-Kitchen Cam')).toBeVisible();
    const hostPendingSas = (await hostPage.getByTestId('pending-sas-Kitchen Cam').textContent()) ?? '';
    expect(camPairHex).toContain(hostPendingSas.trim().split(/\s+/).pop()!);

    await hostPage.getByTestId('approve-btn-Kitchen Cam').click();
    await hostPage.getByRole('button', { name: 'Close' }).click();

    // 5. Camera node enters CameraNodeView and starts streaming.
    await expect(camPage.getByTestId('camera-node-view')).toBeVisible();
    await camPage.getByTestId('cam-start-btn').click();

    // 6. Host TV Wall receives live E2EE WebRTC stream with matching SAS & real frames decoded.
    const tile = hostPage.getByTestId('wall-tile-Kitchen Cam');
    await expect(tile).toBeVisible();
    const video = hostPage.getByTestId('wall-video-Kitchen Cam');
    await expect(video).toBeVisible();

    await expect
      .poll(
        async () => {
          return await hostPage.evaluate(() => {
            const v = document.querySelector('[data-testid="wall-video-Kitchen Cam"]') as HTMLVideoElement | null;
            const statsFn = (window as any).__LANLENS_STATS__;
            const st = statsFn ? statsFn() : null;
            const peer = st?.peers?.find((p: any) => p.name === 'Kitchen Cam');
            return {
              videoWidth: v?.videoWidth ?? 0,
              videoHeight: v?.videoHeight ?? 0,
              readyState: v?.readyState ?? 0,
              e2eeReady: peer?.e2eeReady ?? false,
              decryptedFrames: peer?.decryptedFrames ?? 0,
              decryptionErrors: peer?.decryptionErrors ?? -1,
              sasHex: peer?.sasHex ?? '',
            };
          });
        },
        { timeout: 20_000, intervals: [500] },
      )
      .toMatchObject({
        e2eeReady: true,
        decryptionErrors: 0,
      });

    // Wait specifically for real encrypted + decrypted frames and decoded video dimensions.
    await expect
      .poll(
        async () => {
          const [hostStats, camStats] = await Promise.all([
            hostPage.evaluate(() => {
              const v = document.querySelector('[data-testid="wall-video-Kitchen Cam"]') as HTMLVideoElement | null;
              const st = (window as any).__LANLENS_STATS__();
              const p = st.peers.find((x: any) => x.name === 'Kitchen Cam');
              return {
                videoWidth: v?.videoWidth ?? 0,
                readyState: v?.readyState ?? 0,
                decryptedFrames: p?.decryptedFrames ?? 0,
                decryptionErrors: p?.decryptionErrors ?? 0,
                sasHex: p?.sasHex ?? '',
              };
            }),
            camPage.evaluate(() => {
              const st = (window as any).__LANLENS_STATS__();
              const p = st.peers[0];
              return {
                encryptedFrames: p?.encryptedFrames ?? 0,
                sasHex: p?.sasHex ?? '',
              };
            }),
          ]);
          return {
            hasVideo: hostStats.videoWidth > 0 && hostStats.readyState >= 2,
            encrypted: camStats.encryptedFrames > 0,
            decrypted: hostStats.decryptedFrames > 0,
            zeroErrors: hostStats.decryptionErrors === 0,
            sasMatch: hostStats.sasHex.length > 0 && hostStats.sasHex === camStats.sasHex,
          };
        },
        { timeout: 20_000, intervals: [500] },
      )
      .toEqual({
        hasVideo: true,
        encrypted: true,
        decrypted: true,
        zeroErrors: true,
        sasMatch: true,
      });

    // 7. Zero external network traffic and zero browser storage across ALL contexts.
    expect(externalHits).toEqual([]);
    await assertZeroStorage(hostPage);
    await assertZeroStorage(camPage);
    await assertZeroStorage(attackerPage);

    // 8. Panic Kill-All immediately disconnects camera node and clears TV Wall.
    await hostPage.getByTestId('open-admin-btn').click();
    await hostPage.getByTestId('panic-kill-all-btn').click();
    await hostPage.getByRole('button', { name: 'Close' }).click();

    await expect(hostPage.getByTestId('empty-pair-btn')).toBeVisible();
    await expect(camPage.getByTestId('pair-code-input')).toBeVisible();

    await hostCtx.close();
    await camCtx.close();
    await attackerCtx.close();
  } finally {
    server.proc.kill('SIGTERM');
  }
});
