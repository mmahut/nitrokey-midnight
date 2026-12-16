// Sync the wallet and print addresses and balances.
import { DustAddress } from '@midnight-ntwrk/wallet-sdk';
import { unshieldedToken } from '@midnight-ntwrk/midnight-js-protocol/v9';
import { withWallet, synced } from './wallet.js';
import { MIDNIGHT } from './config.js';

await withWallet(async ({ wallet, signer, address }) => {
  console.log(`Unshielded address (key in Nitrokey ${signer.label}):`, address);
  const state = await synced(wallet);
  console.log('DUST address (software key)              :', DustAddress.encodePublicKey(MIDNIGHT.networkId, state.dust.publicKey));
  console.log('tNIGHT balance (STAR):', state.unshielded.balances[unshieldedToken().raw] ?? 0n);
  console.log('NIGHT UTXOs          :', state.unshielded.availableCoins.map((c) => ({
    value: c.utxo.value,
    registeredForDust: c.meta.registeredForDustGeneration,
  })));
  console.log('DUST balance         :', state.dust.balance(new Date()));
});
process.exit(0);
