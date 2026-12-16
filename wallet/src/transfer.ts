// Send tNIGHT from the Nitrokey-held key to another address. Every unshielded input is signed by
// the device.
// Usage: tsx src/transfer.ts [amountInNight=1] [receiver mn_addr_preview1…]
// The default receiver is the address of the device's receiver slot (NK3_RECEIVER_SLOT, 1).
import { UnshieldedAddress, MidnightBech32m } from '@midnight-ntwrk/wallet-sdk';
import { unshieldedToken } from '@midnight-ntwrk/midnight-js-protocol/v9';
import { withWallet, synced, bech32Unshielded } from './wallet.js';
import { deviceSigner } from './signer.js';
import { RECEIVER_SLOT, MIDNIGHT } from './config.js';

/** Parses a positive NIGHT amount (up to 6 decimal places) into exact STAR units (1 NIGHT = 10^6 STAR). */
function parseNightToStar(input: string): bigint {
  const match = input.trim().match(/^(\d+)(?:\.(\d{1,6}))?$/);
  if (!match) throw new Error(`invalid NIGHT amount: ${JSON.stringify(input)}`);
  const whole = BigInt(match[1]);
  const frac = BigInt((match[2] ?? '').padEnd(6, '0'));
  const star = whole * 1_000_000n + frac;
  if (star <= 0n) throw new Error('transfer amount must be positive');
  return star;
}

const amount = parseNightToStar(process.argv[2] ?? '1');
const receiver = process.argv[3] ?? bech32Unshielded((await deviceSigner(RECEIVER_SLOT, false)).address);
const receiverAddress = MidnightBech32m.parse(receiver).decode(UnshieldedAddress, MIDNIGHT.networkId);

await withWallet(async ({ wallet, signer, address }) => {
  console.log(`From (Nitrokey ${signer.label}): ${address}\nTo                     : ${receiver}\nAmount                 : ${amount} STAR`);
  const before = await synced(wallet);
  console.log('tNIGHT balance before:', before.unshielded.balances[unshieldedToken().raw] ?? 0n);

  const recipe = await wallet.transferTransaction(
    [{ type: 'unshielded', outputs: [{ amount, receiverAddress, type: unshieldedToken().raw }] }],
    { ttl: new Date(Date.now() + 30 * 60 * 1000) },
  );
  console.log('Signing unshielded inputs with the Nitrokey…');
  const signed = await wallet.signRecipe(recipe, signer.sign);
  console.log('Proving (proof server)…');
  const tx = await wallet.finalizeRecipe(signed);
  const id = await wallet.submitTransaction(tx);
  console.log('Submitted transfer:', id);
  console.log(`Nitrokey signatures used: ${signer.signCount()}`);
});
process.exit(0);
