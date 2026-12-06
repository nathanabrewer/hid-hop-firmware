# HID-HOP: vision

Written 2026-11-16. Short on purpose. `GOALS.md` says where each part stands.

## What it is

A small USB stick, an iPhone app and a browser extension that together replace
a password manager and a security key, without asking anyone to trust a
company's servers.

- **The stick** plugs into any computer as an ordinary keyboard and a FIDO2
  security key. Nothing is installed on the computer.
- **The phone** holds the vault. Its key lives in the Secure Enclave and opens
  with Face ID. The phone tells the stick what to type.
- **The extension** tells the phone which login field has focus, as a keyed
  fingerprint of the site and never its address. It holds no secrets.

The stick is real: the Stick A board is in manufacturing as of 2026-11-16.

## Why

A password manager failed its owner, and the alternatives all ask for the
same trust: an account, a subscription, a vault on someone else's servers,
software on every computer. HID-HOP keeps the secrets on hardware the person
owns, and reaches a computer the one way every computer already accepts: a
keyboard.

## Where it is going

1. **A password manager people can simply have.** Import everything from
   1Password, fill on the phone through iOS AutoFill, type into any computer
   through the stick. Free. No servers of ours: the vault lives on the phone
   and, later, in the person's own iCloud.
2. **The owner decides what opens the vault.** Face ID on the phone, recovery
   codes kept where the owner chooses, and a key held in the stick's secure
   element. Several of each, per vault.
3. **Vaults that can be shared** with family, securely, with removal that is
   real.
4. **Hardware that adds protection a person can see.** A stick with a secure
   element. FIDO2 cards that work by NFC. Each step is a reason to own the
   hardware, and the free app is how people arrive at it.
5. **Teaching.** Plain explanations of what a security key is, what a secure
   element is, and how to be safer, that are true whether or not the reader
   ever buys anything.

## Rules that do not bend

- **Security is never weakened to make something work.** If a feature needs a
  protection loosened, the feature is not offered, and the product says why.
- **The most secure path that has been verified.** Where there are several
  ways, they are mapped, and the strongest one actually proven on hardware is
  used. A stronger design replaces it only once it too is proven.
- **Open standards under our own name.** FIDO2, WebAuthn, PIV, RFC 9421. Never
  another maker's identity.
- **Only claim what is verified.** In the product, the documents and the
  marketing alike.
- **No servers, no accounts, no keys of anyone's held by us.**
