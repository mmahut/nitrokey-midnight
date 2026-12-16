// A Midnight wallet whose unshielded (NIGHT) key lives in the Nitrokey.
import { WebSocket } from 'ws';
(globalThis as unknown as { WebSocket?: typeof WebSocket }).WebSocket ??= WebSocket;

import { readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { addressFromKey, Transaction, verifySignature, type Signature, type SignatureVerifyingKey } from '@midnightntwrk/ledger-v9';
import {
  WalletFacade, ShieldedWallet, DustWallet, UnshieldedWallet, WalletSeeds,
  InMemoryTransactionHistoryStorage, WalletEntrySchema, mergeWalletEntries,
  UnshieldedAddress, MidnightBech32m, WalletTransaction, ProtocolVersion,
  type DefaultConfiguration, type FacadeState, type FinalizedTx,
} from '@midnight-ntwrk/wallet-sdk';
import { unshieldedToken } from '@midnight-ntwrk/midnight-js-protocol/v9';
import { MIDNIGHT, SEED_FILE } from './config.js';
import { configuredSigner, deviceSigner, type DeviceSigner } from './signer.js';

export { addressFromKey, verifySignature, UnshieldedAddress, MidnightBech32m, unshieldedToken };
export type { Signature, SignatureVerifyingKey, FacadeState, FinalizedTx };

/** Extracts the 64-hex on-chain transaction hash from a finalized wallet transaction handle. */
export function finalizedTxHash(tx: FinalizedTx): string {
  const unwrapped = WalletTransaction.unwrapWithin<{ transactionHash(): string }>(
    tx,
    ProtocolVersion.makeRange(ProtocolVersion.MinSupportedVersion, ProtocolVersion.MaxSupportedVersion),
  );
  if (unwrapped._tag === 'Right' && typeof unwrapped.right?.transactionHash === 'function') {
    return String(unwrapped.right.transactionHash());
  }
  return Transaction.deserialize('signature', 'proof', 'binding', tx.serialize()).transactionHash();
}

export function loadOrCreateWalletSeeds(file = SEED_FILE): ReturnType<typeof WalletSeeds.fromMasterSeed> {
  try {
    const raw = readFileSync(file, 'utf8').trim();
    if (raw.startsWith('{')) {
      // Exported by `midnight-nk3 seed generate/restore --export-wallet-seeds <file>`.
      const parsed = JSON.parse(raw) as { dust?: unknown; shielded?: unknown };
      if (
        typeof parsed.dust !== 'string' || !/^[0-9a-fA-F]{64}$/.test(parsed.dust) ||
        typeof parsed.shielded !== 'string' || !/^[0-9a-fA-F]{64}$/.test(parsed.shielded)
      ) {
        throw new Error(`exported seed file ${file} must contain 64-hex "dust" and "shielded" fields`);
      }
      return {
        dust: Buffer.from(parsed.dust, 'hex'),
        shielded: Buffer.from(parsed.shielded, 'hex'),
        unshielded: new Uint8Array(32),
      };
    }
    if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
      throw new Error(`seed file ${file} must contain 64 hex characters (32 bytes) or exported JSON`);
    }
    return WalletSeeds.fromMasterSeed(Buffer.from(raw, 'hex'));
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') throw error;
  }
  const seed = randomBytes(32);
  writeFileSync(file, seed.toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  console.log(`Created software seed for DUST at ${file}`);
  return WalletSeeds.fromMasterSeed(seed);
}

export const bech32Unshielded = (addressHex: string) =>
  UnshieldedAddress.codec.encode(MIDNIGHT.networkId, new UnshieldedAddress(Buffer.from(addressHex, 'hex'))).asString();

export type DeviceWallet = { wallet: WalletFacade; signer: DeviceSigner; address: string };
export type WatchWallet = { wallet: WalletFacade; verifyingKey: SignatureVerifyingKey; addressHex: string; address: string };

/** Opens a wallet whose unshielded side is initialized from an x-only verifying key (no USB device needed). */
export async function openWatchWallet(verifyingKeyHex: string): Promise<WatchWallet> {
  if (!/^[0-9a-f]{64}$/i.test(verifyingKeyHex)) {
    throw new Error('verifyingKeyHex must be 64 hex characters (32 bytes)');
  }
  const verifyingKey: SignatureVerifyingKey = { tag: 'schnorr', value: verifyingKeyHex.toLowerCase() };
  const addressHex = addressFromKey(verifyingKey);
  const address = bech32Unshielded(addressHex);
  const seeds = loadOrCreateWalletSeeds();
  const configuration: DefaultConfiguration = {
    networkId: MIDNIGHT.networkId,
    indexerClientConnection: { indexerHttpUrl: MIDNIGHT.indexerHttpUrl, indexerWsUrl: MIDNIGHT.indexerWsUrl },
    provingServerUrl: new URL(MIDNIGHT.proofServerUrl),
    relayURL: new URL(MIDNIGHT.nodeUrl),
    txHistoryStorage: new InMemoryTransactionHistoryStorage(WalletEntrySchema, mergeWalletEntries),
    costParameters: { additionalFeeOverhead: 300_000_000_000_000n, feeBlocksMargin: 5 },
  };
  // The unshielded wallet is started from the device's public key only: it never sees a secret.
  const unshielded = {
    publicKey: verifyingKey,
    addressHex,
    address,
  };
  const wallet = await WalletFacade.init({
    configuration,
    shielded: (config) => ShieldedWallet(config).startWithSeed(seeds.shielded),
    unshielded: (config) => UnshieldedWallet(config).startWithPublicKey(unshielded as Parameters<ReturnType<typeof UnshieldedWallet>['startWithPublicKey']>[0]),
    dust: (config) => DustWallet(config).startWithSeed(seeds.dust),
  });
  await wallet.start(seeds);
  return { wallet, verifyingKey, addressHex, address };
}

export async function openWallet(slot?: number): Promise<DeviceWallet> {
  const signer = slot !== undefined ? await deviceSigner(slot) : await configuredSigner();
  const { wallet, address } = await openWatchWallet(signer.verifyingKey.value);
  return { wallet, signer, address };
}

export async function withWallet<T>(fn: (dw: DeviceWallet) => Promise<T>, slot?: number): Promise<T> {
  const dw = await openWallet(slot);
  try {
    return await fn(dw);
  } finally {
    await dw.wallet.stop();
  }
}

export async function synced(wallet: WalletFacade): Promise<FacadeState> {
  const t0 = Date.now();
  const timer = setInterval(() => process.stdout.write(`  syncing… ${Math.round((Date.now() - t0) / 1000)}s\r`), 5000);
  try {
    return await wallet.waitForSyncedState();
  } finally {
    clearInterval(timer);
    if (process.stdout.isTTY) process.stdout.write('\r\x1b[2K');
  }
}
