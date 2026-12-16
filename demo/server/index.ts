// Companion HTTP bridge for the iPhone NFC light wallet (demo/ios).
//
// Syncs a read-only unshielded wallet for any Nitrokey verifying key, builds unsigned transfer
// recipes, streams each signing segment to the iPhone so one NFC tap signs all segments, verifies
// every signature against ledger-v9, then proves (local proof server) and submits to Preview.
//
// Run: cd wallet && MN_PROOF_SERVER=http://127.0.0.1:6310 npx tsx ../demo/server/index.ts

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomBytes } from 'node:crypto';
import { MIDNIGHT } from '../../wallet/src/config.js';
import {
  openWatchWallet,
  verifySignature,
  finalizedTxHash,
  UnshieldedAddress,
  MidnightBech32m,
  unshieldedToken,
  type WatchWallet,
  type FacadeState,
  type Signature,
} from '../../wallet/src/wallet.js';

const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? '0.0.0.0';

type WalletEntry = {
  watch: WatchWallet;
  state: FacadeState | null;
  syncError: string | null;
  syncPromise: Promise<FacadeState>;
};

type SigningSession = {
  id: string;
  verifyingKeyHex: string;
  segmentIndex: number;
  pendingData: Uint8Array | null;
  deliverSignature: ((sig: Signature) => void) | null;
  failSignature: ((err: Error) => void) | null;
  waitNext: Promise<NextStep>;
  resolveNext: ((step: NextStep) => void) | null;
  done: Promise<void>;
  createdAt: number;
};

type NextStep =
  | { done: false; segmentIndex: number; dataHex: string }
  | { done: true; txId: string; txHash: string; txIdentifier: string; signaturesUsed: number }
  | { done: true; error: string };

const wallets = new Map<string, Promise<WalletEntry>>();
const sessions = new Map<string, SigningSession>();

function getOrStartWallet(verifyingKeyHex: string): Promise<WalletEntry> {
  const key = verifyingKeyHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(key)) {
    throw new Error('verifyingKeyHex must be 64 hex characters');
  }
  let existing = wallets.get(key);
  if (!existing) {
    existing = (async () => {
      console.log(`[bridge] opening watch wallet for ${key.slice(0, 16)}…`);
      const watch = await openWatchWallet(key);
      console.log(`[bridge] address: ${watch.address} (syncing…)`);
      const entry: WalletEntry = {
        watch,
        state: null,
        syncError: null,
        syncPromise: watch.wallet.waitForSyncedState().then(
          (state) => {
            entry.state = state;
            console.log(`[bridge] synced ${watch.address}`);
            return state;
          },
          (err: unknown) => {
            entry.syncError = err instanceof Error ? err.message : String(err);
            console.error(`[bridge] sync failed for ${watch.address}:`, entry.syncError);
            throw err;
          },
        ),
      };
      return entry;
    })();
    existing.catch(() => wallets.delete(key));
    wallets.set(key, existing);
  }
  return existing;
}

function parseNightToStar(input: string): bigint {
  const match = input.trim().match(/^(\d+)(?:\.(\d{1,6}))?$/);
  if (!match) throw new Error(`invalid NIGHT amount: ${JSON.stringify(input)}`);
  const whole = BigInt(match[1]);
  const frac = BigInt((match[2] ?? '').padEnd(6, '0'));
  const star = whole * 1_000_000n + frac;
  if (star <= 0n) throw new Error('amount must be positive');
  return star;
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buf.length;
    if (size > 64 * 1024) throw new Error('request body too large');
    chunks.push(buf);
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(payload),
  });
  res.end(payload);
}

async function startTransfer(verifyingKeyHex: string, toAddress: string, amountNight: string): Promise<{
  sessionId: string;
  segmentIndex: number;
  dataHex: string;
}> {
  const entry = await getOrStartWallet(verifyingKeyHex);
  if (!entry.state) {
    throw new Error('wallet is still syncing — wait for synced=true before transferring');
  }
  // Abort any stale signing session for this wallet and wait for its recipe to revert.
  for (const [oldId, old] of sessions) {
    if (old.verifyingKeyHex === entry.watch.verifyingKey.value) {
      if (old.failSignature) {
        old.failSignature(new Error('superseded by a new transfer attempt'));
        old.failSignature = null;
        old.deliverSignature = null;
      }
      sessions.delete(oldId);
      await old.done;
    }
  }
  const amount = parseNightToStar(amountNight);
  const receiverAddress = MidnightBech32m.parse(toAddress.trim()).decode(UnshieldedAddress, MIDNIGHT.networkId);

  const recipe = await entry.watch.wallet.transferTransaction(
    [{ type: 'unshielded', outputs: [{ amount, receiverAddress, type: unshieldedToken().raw }] }],
    { ttl: new Date(Date.now() + 30 * 60 * 1000) },
  );

  const id = randomBytes(16).toString('hex');
  const session: SigningSession = {
    id,
    verifyingKeyHex: entry.watch.verifyingKey.value,
    segmentIndex: 0,
    pendingData: null,
    deliverSignature: null,
    failSignature: null,
    waitNext: Promise.resolve({ done: true, error: 'uninitialized' }),
    resolveNext: null,
    done: Promise.resolve(),
    createdAt: Date.now(),
  };

  const resetWaitNext = () => {
    session.waitNext = new Promise<NextStep>((resolve) => {
      session.resolveNext = resolve;
    });
  };
  resetWaitNext();
  sessions.set(id, session);

  // Run signRecipe -> finalizeRecipe -> submitTransaction in the background, pausing on each
  // segment for the iPhone to return a Nitrokey NFC signature.
  const firstPromise = session.waitNext;
  let signaturesUsed = 0;
  session.done = (async () => {
    let submitted = false;
    try {
      const signed = await entry.watch.wallet.signRecipe(recipe, async (data: Uint8Array) => {
        const idx = session.segmentIndex++;
        session.pendingData = data;
        const dataHex = Buffer.from(data).toString('hex');
        console.log(`[bridge] session ${id.slice(0, 8)} requesting NFC signature #${idx} (${data.length} bytes)`);

        const sigPromise = new Promise<Signature>((resolve, reject) => {
          const timer = setTimeout(() => {
            session.deliverSignature = null;
            session.failSignature = null;
            reject(new Error('NFC signing timed out after 60s'));
          }, 60_000);
          session.deliverSignature = (sig) => {
            clearTimeout(timer);
            resolve(sig);
          };
          session.failSignature = (err) => {
            clearTimeout(timer);
            reject(err);
          };
        });
        session.resolveNext?.({ done: false, segmentIndex: idx, dataHex });
        resetWaitNext();

        const sig = await sigPromise;
        signaturesUsed++;
        return sig;
      });
      console.log(`[bridge] session ${id.slice(0, 8)} proving (${signaturesUsed} signatures)…`);
      const tx = await entry.watch.wallet.finalizeRecipe(signed);
      let extractedHash: string | null = null;
      try {
        extractedHash = finalizedTxHash(tx);
      } catch (hashErr: unknown) {
        console.warn(`[bridge] session ${id.slice(0, 8)} could not extract tx hash:`, hashErr);
      }
      const txIdentifier = await entry.watch.wallet.submitTransaction(tx);
      submitted = true;
      const txHash = extractedHash ?? txIdentifier;
      console.log(`[bridge] session ${id.slice(0, 8)} submitted tx hash=${txHash} id=${txIdentifier}`);
      session.resolveNext?.({ done: true, txId: txHash, txHash, txIdentifier, signaturesUsed });
    } catch (error: unknown) {
      const msg = error instanceof Error ? error.message : String(error);
      console.error(`[bridge] session ${id.slice(0, 8)} failed:`, msg);
      if (!submitted) {
        try {
          await entry.watch.wallet.revert(recipe, msg);
          console.log(`[bridge] session ${id.slice(0, 8)} reverted recipe (UTXOs released)`);
        } catch (revertErr: unknown) {
          console.error(`[bridge] session ${id.slice(0, 8)} revert failed:`, revertErr);
        }
      }
      session.resolveNext?.({ done: true, error: msg });
    } finally {
      setTimeout(() => sessions.delete(id), 60_000);
    }
  })();

  const first = await firstPromise;
  if (first.done) {
    throw new Error('error' in first ? first.error : 'transfer needed no signatures');
  }
  return { sessionId: id, segmentIndex: first.segmentIndex, dataHex: first.dataHex };
}

async function submitSignature(sessionId: string, signatureHex: string): Promise<NextStep> {
  const session = sessions.get(sessionId);
  if (!session || !session.deliverSignature || !session.pendingData) {
    throw new Error('unknown or inactive signing session');
  }
  const cleanHex = signatureHex.trim().toLowerCase();
  if (!/^[0-9a-f]{128}$/.test(cleanHex)) {
    throw new Error('signatureHex must be 128 hex characters (64 bytes)');
  }
  const signature: Signature = { tag: 'schnorr', value: cleanHex };
  const vk = { tag: 'schnorr' as const, value: session.verifyingKeyHex };
  if (!verifySignature(vk, session.pendingData, signature)) {
    throw new Error('Nitrokey signature failed ledger-v9 verification');
  }
  console.log(`[bridge] session ${sessionId.slice(0, 8)} verified signature -> ${cleanHex.slice(0, 16)}…`);
  const deliver = session.deliverSignature;
  session.deliverSignature = null;
  session.failSignature = null;
  session.pendingData = null;
  const nextPromise = session.waitNext;
  deliver(signature);

  const next = await nextPromise;
  if (next.done && 'error' in next) {
    throw new Error(next.error);
  }
  return next;
}

const server = createServer(async (req, res) => {
  try {
    const url = req.url ?? '/';
    if (req.method === 'GET' && url === '/api/health') {
      return sendJson(res, 200, {
        ok: true,
        networkId: MIDNIGHT.networkId,
        proofServerUrl: MIDNIGHT.proofServerUrl,
      });
    }

    if (req.method === 'POST' && url === '/api/wallet/status') {
      const body = await readJson(req);
      const vk = String(body.verifyingKeyHex ?? '');
      const entry = await getOrStartWallet(vk);
      const state = entry.state;
      const balanceStar = state ? (state.unshielded.balances[unshieldedToken().raw] ?? 0n).toString() : null;
      const utxos = state
        ? state.unshielded.availableCoins.map((c) => ({
            valueStar: c.utxo.value.toString(),
            registeredForDust: c.meta.registeredForDustGeneration,
          }))
        : [];
      const dustBalance = state ? state.dust.balance(new Date()).toString() : null;
      return sendJson(res, 200, {
        verifyingKeyHex: entry.watch.verifyingKey.value,
        address: entry.watch.address,
        synced: state !== null,
        syncError: entry.syncError,
        balanceStar,
        utxos,
        dustBalance,
      });
    }

    if (req.method === 'POST' && url === '/api/transfer/start') {
      const body = await readJson(req);
      const result = await startTransfer(
        String(body.verifyingKeyHex ?? ''),
        String(body.toAddress ?? ''),
        String(body.amountNight ?? ''),
      );
      return sendJson(res, 200, result);
    }

    if (req.method === 'POST' && url === '/api/transfer/signature') {
      const body = await readJson(req);
      const result = await submitSignature(
        String(body.sessionId ?? ''),
        String(body.signatureHex ?? ''),
      );
      return sendJson(res, 200, result);
    }

    sendJson(res, 404, { error: `not found: ${req.method} ${url}` });
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    sendJson(res, 400, { error: message });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Midnight NFC bridge listening on http://${HOST}:${PORT}`);
  console.log(`Network: ${MIDNIGHT.networkId} | Proof server: ${MIDNIGHT.proofServerUrl}`);
});
