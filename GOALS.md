# HID-HOP: goals

Updated 2026-11-27. One line of truth per goal: what "done" means and where it
stands. `VISION.md` says why. Detail lives in the documents named.

States: **verified** (seen working on real hardware), **built** (written and
tested in software, not yet seen on hardware), **designed**, **not started**.

## Now

| # | Goal | Done when | State |
|---|---|---|---|
| 1 | **Stick A boards in hand and alive** | A board enumerates over USB, the regulator and secure element answer, it fits real ports | Ten boards assembled by PCBWay and in transit (owner, 2026-11-27); their photos were checked against the design on 2026-11-23. None powered on yet. Firmware has no board definition for it. Plans: `docs/STICK-A-FIRMWARE-PLAN.md`, `docs/STICK-A-FLASHING.md`. `hid-hop-hardware/stick-a/` |
| 2 | **The vault cannot be lost** | A backup the owner controls, an export, and a restore onto a second phone that has actually been done | Not started. Today the vault is on one phone; a phone backup plus the recovery code is the only way back, and that restore is untested. `hid-hop-ios/docs/replacing-1password.md` |
| 3 | **Replace 1Password on the iPhone** | The owner uses HID-HOP alone for two weeks | AutoFill provider, one-time codes, setup checklist: built, not yet seen filling on the phone. Saving logins, passkeys, full editing: not started. `hid-hop-ios/docs/vault-app.md` |
| 4 | **Sign in on a computer from the phone** | One tap types username, password and code on real sites | Pairing, import and a typed username: verified 2026-11-14. Password and code following, Enter, texted codes: built. `hid-hop-ios/docs/browser-context.md` |

## Next

| # | Goal | Done when | State |
|---|---|---|---|
| 5 | **Logins reach the stick by the strongest proven path** | Each login is sealed to the stick on top of the Bluetooth link, and each fill needs a press of its button, both proven on hardware | Today's path (Secure Connections only, authenticated link, PIN session) is in the firmware on the dongle. Sealing and the button press: designed. The dongle's access PIN defaults to 123456 and must be changed. |
| 6 | **The stick's secure element can open the vault** | A Stick A key slot is on a vault's list and opens it, with all eight conditions met | Phone side built, tested against a stand-in. No dongle is accepted yet, on purpose. Needs goal 1. `hid-hop-ios/docs/vault-access.md` §4 |
| 7 | **A second device** | Two devices edit offline and merge without losing a password | Designed (`hid-hop-ios/docs/vault-design.md`). Not started. |
| 8 | **FIDO2 cards by NFC** | A real card passes the check on the phone and signs in on a web page in Safari | Built. Not yet run on a real card. |

## Later

| # | Goal | Done when | State |
|---|---|---|---|
| 9 | **Shared vaults** | Owner and one family member share a vault; removal changes its key | Designed (`hid-hop-ios/docs/password-manager-v1.md` §4). Needs goal 7. |
| 10 | **Outside review of the vault's cryptography** | Someone outside the project has reviewed it and the findings are closed | Not started. Required before goal 11. |
| 11 | **A free app for anyone, with the teaching beside it** | On the App Store; explainers published | An idea, not a decision. Needs goals 2, 7 and 10. |
| 12 | **Trust and compliance for selling hardware** | Our own AAGUID and attestation, a counter that counts, FCC Part 15B, a USB vendor ID of our own | Not started. `docs/BACKLOG.md`, "Trust and compliance before selling hardware" |

## Standing decisions waiting on the owner

- "Press Enter to sign in" is on by default at the owner's earlier request; a
  security review called it a convenience default.
- Suggestions above the iPhone keyboard are off by default.
- Whether the stick is a spare way into the vault, or required together with
  the phone, or the owner's choice per vault.
- Running an offline signing key so phones can check a stick's secure element.
