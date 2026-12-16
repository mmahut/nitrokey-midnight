// Network and device settings. Everything can be overridden from the environment.

const NETWORKS = {
  preview: {
    networkId: 'preview',
    indexerHttpUrl: 'https://indexer.preview.midnight.network/api/v4/graphql',
    indexerWsUrl: 'wss://indexer.preview.midnight.network/api/v4/graphql/ws',
    nodeUrl: 'wss://rpc.preview.midnight.network',
  },
} as const;
const NET = NETWORKS[(process.env.MN_NETWORK ?? 'preview') as keyof typeof NETWORKS];
if (!NET) throw new Error(`unknown MN_NETWORK ${process.env.MN_NETWORK}`);

export const MIDNIGHT = {
  networkId: NET.networkId as string,
  indexerHttpUrl: process.env.MN_INDEXER ?? NET.indexerHttpUrl,
  indexerWsUrl: process.env.MN_INDEXER_WS ?? NET.indexerWsUrl,
  nodeUrl: process.env.MN_NODE ?? NET.nodeUrl,
  proofServerUrl: process.env.MN_PROOF_SERVER ?? 'http://127.0.0.1:6300',
};

function envInt(name: string, fallback: number, min = 0): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  if (!/^\d+$/.test(raw)) throw new Error(`${name} must be an integer >= ${min}, got ${JSON.stringify(raw)}`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min) {
    throw new Error(`${name} must be an integer >= ${min}, got ${JSON.stringify(raw)}`);
  }
  return value;
}

/** The `midnight-nk3` tool (components/nitrokey-midnight-cli). */
export const MIDNIGHT_NK3 = process.env.MIDNIGHT_NK3 ??
  new URL('../../target/debug/midnight-nk3', import.meta.url).pathname;
/** Key mode: 'slot' (default, on-device slot key) or 'hd' (BIP-39 / BIP-32 m/44'/2400'/a'/r/i). */
export const NK3_MODE = (process.env.NK3_MODE ?? 'slot') as 'slot' | 'hd';
if (NK3_MODE !== 'slot' && NK3_MODE !== 'hd') {
  throw new Error(`NK3_MODE must be 'slot' or 'hd', got ${JSON.stringify(NK3_MODE)}`);
}
/** Key slot of the sender, and of the default receiver of a transfer (when NK3_MODE=slot). */
export const SLOT = envInt('NK3_SLOT', 0);
export const RECEIVER_SLOT = envInt('NK3_RECEIVER_SLOT', 1);
/** HD derivation path components when NK3_MODE=hd (default m/44'/2400'/0'/0/0, matching Lace). */
export const HD_ACCOUNT = envInt('NK3_ACCOUNT', 0);
export const HD_ROLE = envInt('NK3_ROLE', 0);
export const HD_INDEX = envInt('NK3_INDEX', 0);
/** How often a signature is requested again when the device was not touched in time. */
export const TOUCH_ATTEMPTS = envInt('NK3_TOUCH_ATTEMPTS', 10, 1);

// Software seeds of the DUST and shielded wallets. Accepts either:
//  - a 64-hex file (separate local software seed, default), OR
//  - a JSON file exported by `midnight-nk3 seed generate/restore --export-wallet-seeds <file>`
//    containing only the derived 32-byte `dust` and `shielded` seeds (never the master seed).
export const SEED_FILE = process.env.MN_SEED_FILE ?? new URL('../.wallet-seed', import.meta.url).pathname;
