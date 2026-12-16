// A Midnight unshielded signer backed by a key in a Nitrokey 3 (through the midnight-nk3 tool).
//
// Midnight's "schnorr" signature is BIP-340 over sha256(data); the verifying key is the 32-byte
// x-only public key and the user address is sha256(verifying key). The device hashes the data
// itself, so the data is sent as it is.
import { spawn } from 'node:child_process';
import { verifySignature, addressFromKey, type Signature, type SignatureVerifyingKey } from '@midnightntwrk/ledger-v9';
import { MIDNIGHT_NK3, TOUCH_ATTEMPTS, NK3_MODE, SLOT, HD_ACCOUNT, HD_ROLE, HD_INDEX } from './config.js';

function nk3(args: string[], stdin?: Uint8Array): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(MIDNIGHT_NK3, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = '';
    child.stdout.on('data', (chunk) => (out += chunk));
    child.stderr.on('data', (chunk) => (err += chunk));
    child.on('error', (error) => reject(new Error(`cannot run ${MIDNIGHT_NK3}: ${error.message}`)));
    child.on('close', (code) => {
      if (code === 0) return resolve(out);
      const message = err.split('\n').filter((line) => line.startsWith('error:')).join(' ') || err.trim();
      reject(new Error(`midnight-nk3 ${args[0]}: ${message}`));
    });
    child.stdin.end(stdin ? Buffer.from(stdin) : undefined);
  });
}

const matchHex = (text: string, pattern: RegExp, what: string): string => {
  const match = text.match(pattern);
  if (!match?.[1]) throw new Error(`midnight-nk3 printed no ${what}`);
  return match[1];
};

export type DeviceSigner = {
  slot?: number;
  label: string;
  verifyingKey: SignatureVerifyingKey;
  /** hex UserAddress */
  address: string;
  signCount: () => number;
  /** SDK `SignSegment`: (data) => Promise<Signature> */
  sign: (data: Uint8Array) => Promise<Signature>;
};

async function buildSigner(
  label: string,
  pubkeyArgs: string[],
  signArgs: string[],
  log: boolean,
  slot?: number,
): Promise<DeviceSigner> {
  const out = await nk3(pubkeyArgs);
  const verifyingKey: SignatureVerifyingKey = {
    tag: 'schnorr',
    value: matchHex(out, /^verifying key:\s*([0-9a-f]{64})$/m, 'verifying key'),
  };
  let count = 0;
  return {
    slot,
    label,
    verifyingKey,
    address: addressFromKey(verifyingKey),
    signCount: () => count,
    sign: async (data: Uint8Array) => {
      // The device waits 30 s for a touch. Ask again for a few minutes before giving up: the
      // request often comes after a long sync, when nobody is looking at the device.
      let raw: string | undefined;
      for (let attempt = 1; raw === undefined; attempt++) {
        if (log) console.log(`  [nitrokey] ${data.length}-byte segment for ${label}: TOUCH THE DEVICE (attempt ${attempt} of ${TOUCH_ATTEMPTS}, 30 s each)\x07`);
        try {
          raw = matchHex(await nk3(signArgs, data), /^([0-9a-f]{128})$/m, 'signature');
        } catch (error: unknown) {
          const message = error instanceof Error ? error.message : String(error);
          if (attempt >= TOUCH_ATTEMPTS || !message.includes('not touched in time')) throw error;
        }
      }
      const signature: Signature = { tag: 'schnorr', value: raw };
      // Never hand the wallet a signature the ledger would reject.
      if (!verifySignature(verifyingKey, data, signature)) throw new Error('device signature failed ledger verification');
      count++;
      if (log) console.log(`  [nitrokey] signed -> ${raw.slice(0, 16)}… (ledger verify OK)`);
      return signature;
    },
  };
}

/** Reads the verifying key of a slot. Fails if the slot is empty. */
export async function deviceSigner(slot: number, log = true): Promise<DeviceSigner> {
  return buildSigner(`slot ${slot}`, ['pubkey', String(slot)], ['sign', String(slot), '-'], log, slot);
}

/** Reads the verifying key derived at m/44'/2400'/account'/role/index from the device's HD seed. */
export async function hdSigner(account = HD_ACCOUNT, role = HD_ROLE, index = HD_INDEX, log = true): Promise<DeviceSigner> {
  const path = `m/44'/2400'/${account}'/${role}/${index}`;
  const pathArgs = ['--account', String(account), '--role', String(role), '--index', String(index)];
  return buildSigner(`HD ${path}`, ['hd', 'pubkey', ...pathArgs], ['hd', 'sign', ...pathArgs, '-'], log);
}

/** Opens the signer configured via NK3_MODE ('slot' or 'hd'). */
export async function configuredSigner(log = true): Promise<DeviceSigner> {
  return NK3_MODE === 'hd' ? hdSigner(HD_ACCOUNT, HD_ROLE, HD_INDEX, log) : deviceSigner(SLOT, log);
}
