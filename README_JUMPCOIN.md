# Jumpcoin Ledger Hardware Wallet App

Standalone fork of **LedgerHQ/app-bitcoin-new v2.4.5** configured for **Jumpcoin (`JUMP`)** across all 5 active Ledger devices:
- **Nano S Plus** (`dist/nanos2/app.elf`, `app.hex`)
- **Nano X** (`dist/nanox/app.elf`, `app.hex`)
- **Ledger Stax** (`dist/stax/app.elf`, `app.hex`)
- **Ledger Flex** (`dist/flex/app.elf`, `app.hex`)
- **Ledger Apex P** (`dist/apex_p/app.elf`, `app.hex`)

> Note: Discontinued **Ledger Nano S** (`128 KB` flash) cannot fit `app-bitcoin-new v2.4.5`.

## Jumpcoin Coin Parameters
- `BIP44_COIN_TYPE = 31242` (SLIP-44 PR `~/slips-pr`, commit `9051457`)
- Allowed load paths: `*/31242'` (SLIP-44) and `*/278'` (legacy wallets)
- `COIN_P2PKH_VERSION = 43` (`J...`)
- `COIN_P2SH_VERSION = 122`
- `COIN_COINID_SHORT = "JUMP"`

## Upstream PR Workflow
1. Merge SLIP-44 PR (`satoshilabs/slips`, coin type `31242`).
2. Push this repo to GitHub (`jumpcoin/app-jumpcoin-ledger`) on branch `jumpcoin`.
3. Test with Speculos + real device sideloading (`ledgerctl install`).
4. Submit to Ledger Developer Portal / security audit for Ledger Live distribution.
