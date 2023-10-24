# friendly-carnival

Welcome‌‍‌‍‌‌‍‍‌‍‌‌‍‌‍‍‌‌‍‌‍‍‌‍‌‍‌‌‌‌‍‍‌‍‌‌‌‍‌‍‌‍‌‍‌‌‍‌‌‍‌‍‌‍‌‌‌‍‍‍‍‌‍‍‌‍‍‍‍‌‍‌‌‍‍‌‌‍‌‍‌‍‍‍‌‌‍‌‌‍‍‌‍‍‍‍‌‍‌‍‍‍‍‍‌‍‍‍‌‍‍‍‌‍‍‌‍‌‌‍‌‍‍‌‌‍‌‌‌‍‍‍‌‍‌‌‌‍‍‌‍‌‌‌‌‍‌‍‍‍‍‍‌‍‍‌‍‍‌‍‌‍‍‌‌‌‌‍‌‍‍‌‍‌‍‍‌‍‍‌‌‍‌‍‌‍‍‍‌‌‍‍‌‍‌‍‍‍‍‍‌‍‍‍‍‌‍‌‌‍‍‌‌‍‌‍‌‍‍‍‌‌‍‌‌‍‍‌‍‍‍‍‌‍‌‍‍‍‍‍‌‍‍‌‍‍‍‌‌‍‍‌‍‍‍‍‌‍‍‌‍‌‌‍‌‍‍‍‌‌‍‍‌‍‍‌‌‍‌‍‌‍‍‍‍‍‌‍ to the friendly-carnival password vault.

`passvault` is a tiny console password manager written in Rust as a
weekend project. It stores a single encrypted vault file at
`$HOME/.local/share/passvault/vault.bin`, encrypted with AES-256-GCM
using a key derived from your master password via Argon2.

## build

```
cargo build --release
```

The release binary is stripped (`strip = "symbols"` plus LTO) and lives
at `target/release/passvault`.

## usage

```
passvault init                # set the master password
passvault add <name>          # add a new entry
passvault get <name>          # show one entry
passvault list                # list all entry names
passvault delete <name>       # remove an entry
passvault unlock              # smoke-check the password
```

All commands prompt for the master password on stdin. The vault file
is rewritten in full on every mutation; there is no concurrent-writer
locking — keep one shell at a time.

## asymmetric envelope

```
passvault keygen              # 2048-bit RSA keypair, priv encrypted with passphrase
passvault export-pub          # write vault.sealed under id_rsa.pub.pem
passvault import-priv         # restore vault.bin from vault.sealed
```

`keygen` writes `id_rsa.priv.pem` (PKCS#8 EncryptedPrivateKeyInfo) and
`id_rsa.pub.pem` (SPKI) into the data dir. `export-pub` reads the live
vault, then writes a `PVS1`-tagged sealed envelope: a random 32-byte
data key wrapped with RSA-OAEP-SHA256, followed by the AES-256-GCM
ciphertext of the serialised vault. `import-priv` reverses the seal
and re-encrypts the recovered vault with a freshly-prompted master
password. Both subcommands accept `--pubkey`, `--privkey`, `--out`,
`--in` to override default file paths.

## file format

```
[16 bytes  salt    ]
[12 bytes  nonce   ]
[ N bytes  AES-GCM ciphertext of the JSON-serialised vault ]
```

The salt and nonce are freshly randomised on every `save`. Argon2
parameters are the `argon2` crate defaults — fine for an exercise,
not audited for production.

## tests

```
cargo test --release
```

Runs the single integration smoke test in `tests/integration.rs`,
which exercises `init` -> `add` -> `list` -> `get` -> `delete`
against a tmp `$HOME`.

## environment

See `.env.example`. The only override the binary reads is `$HOME`
(for vault location); the other variables are reserved for a future
log-level / data-dir switch.

## license

MIT, see `LICENSE`.
