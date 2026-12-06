# Password and code fill: design

Status: design only, nothing here is implemented. Date: 2026-11-08.
Update 2026-11-09: decisions in `hid-hop-ios/docs/password-manager-v1.md`
supersede parts of this document. The dongle always types (no DOM fill), and
the existing Cryptnox extension reaches the dongle through its native helper
(not WebHID). That doc also adds family vaults and the first-release order.
Scope: how HID-HOP puts passwords, usernames and one-time codes into websites and
computers, as part of replacing a password manager such as 1Password. The vault
format and its iCloud storage are designed separately; this document only assumes
the phone can decrypt one vault item when the user asks for it.

## 1. What exists today, and the core idea

- The dongle is a USB composite device: boot-protocol keyboard
  (`CONFIG_USB_HID_BOOT_PROTOCOL=y`), mouse, consumer control, and a FIDO2
  CTAPHID interface (`src/fido2_usb.c`). The phone drives it over BLE.
- `CMD_KEYBOARD_TYPE` (0x20) types up to 64 ASCII bytes per frame using a
  **US-layout** table (`ascii_to_hid_table` in `src/hid_keyboard.c`). Characters
  it can't map are skipped with only a log warning. For passwords that is a bug,
  not a fallback (see section 7).
- `CMD_KEYBOARD_UNICODE` (0x25) enters code points through the host's Unicode
  input method (`docs/ios-emoji-unicode.md`).
- `CMD_GET_KBD_LEDS` (0xA0) reports the host's Caps/Num Lock state.
- The iOS app has a "Type Password" sheet (`PasswordAutofillView` in
  `TouchpadView.swift`). It uses iOS Password AutoFill (`textContentType =
  .password`) to put a password in a local text field, then `sendText()` sends it
  as `CMD_KEYBOARD_TYPE`. Nothing checks which computer, app or field gets it.

The core idea: **the vault and its decryption stay on the phone, and the dongle
is a real keyboard.** Every fill ends with the user pressing the dongle button,
and then either the dongle types the secret or (in the extension path) a
browser-verified page gets it. What changes from one method to the next is how
much we know about *where* the keystrokes will land. The methods below go from
most knowledge to least. Each fill's audit entry says which method it used.

What this buys over a software manager, stated plainly: malware on the computer
can't dump the vault, because each secret needs a phone confirmation plus a
physical button press. What it doesn't buy: once typed, a password is on the
host like any other keystrokes, and a keylogger there sees it.

## 2. Answers to the owner's three questions

**How do we detect a password field?** On a computer, only software running on
that computer can see it: a browser extension reading the DOM (section 3), or a
desktop helper reading the OS accessibility tree (section 4). The dongle is a
keyboard and can't see the screen, and a phone camera can only guess. Without
the extension or helper we don't detect the field. The user puts the cursor
there, and we say so in the UI.

**Very basic sites with no real security?** Three cases:
1. *Plain `http://` sites.* The scheme is part of the origin we store. A login
   saved on `https://x.com` never fills on `http://x.com`. A login saved on an
   http site fills only after a warning that the password crosses the network
   unencrypted.
2. *Sloppy markup.* Some pages have no `autocomplete` attributes, a password
   box that is `type=text`, PIN codes split across six inputs, or a login form
   inside a modal built by script. Typing through the keyboard copes with all of
   these better than setting values in the page, because the page sees real key
   events. Detection falls back to heuristics (section 3.1). Where they fail, the
   user clicks into the field and fills from the extension menu or the phone.
3. *Low-value accounts* (forums, a router admin page). These are tempting
   places to skip confirmation. We don't skip the button press. The user can mark
   an item "quick" so the phone shows no extra prompt and only the button press
   remains. The button press is what makes keystrokes appear on purpose, and it
   costs half a second.

**Should the phone camera read the URL so the user can confirm?** Yes, but only
as a convenience for picking the right item. It is not a security check, and the
UI must not suggest it is one. Section 5 explains why.

## 3. Method 1: browser extension (most reliable)

### 3.1 Field detection

A content script runs in every frame (`all_frames: true`,
`match_origin_as_fallback: true` so `about:blank`/`srcdoc` frames are covered
[CS]). Classification, in order of confidence:

| Signal | Meaning |
|---|---|
| `autocomplete="current-password"` | Sign-in password [WHATWG] |
| `autocomplete="new-password"` | Sign-up or change: offer to generate and save, never fill an old one |
| `autocomplete="one-time-code"` | OTP / TOTP field |
| `autocomplete="username"` / `"email"` / `"webauthn"` | Username; `webauthn` also means a passkey prompt is possible |
| `input[type=password]` without autocomplete | Password; current vs new guessed from form shape (one vs two password fields, button text) |
| `inputmode=numeric` + `maxlength` 4–8, or N adjacent `maxlength=1` inputs | Likely OTP |
| Field inside open shadow roots | Walk them. Closed shadow roots can't be read, so fall back to the focused element |

Fill only fields that can be seen: they need a non-zero size, must be on screen,
must not be `opacity:0` or covered by another element (`elementFromPoint` at
the field's centre must return the field), and must be focused by the user. This
matters because of the 2025 "DOM-based extension clickjacking" attacks, which
tricked several managers' in-page menus into filling hidden forms [CLICKJACK].
Our confirmation happens on the phone and the dongle button, where a page can't
put anything on top of it. That removes the attack's main trick but not the
hidden-field check, which we still need.

### 3.2 Origin matching and phishing defense

- Take the origin from the browser, never from the page: `sender.origin` /
  `sender.url` on the runtime message [MSG], cross-checked against the frame
  the content script runs in.
- Reduce it to the registrable domain (eTLD+1) using the Public Suffix List
  [PSL], bundled with the extension and updated with each release. A login saved
  for `accounts.google.com` matches `google.com`. `paypal.com.evil.io` reduces
  to `evil.io` and does not match. Each item can be set to "exact host only",
  e.g. for `*.github.io`, `*.herokuapp.com` and other shared-hosting suffixes
  (these are on the PSL's private section, so the default already treats each
  subdomain as separate).
- **Iframes:** fill a frame only if *its own* origin matches the item. A
  cross-origin login frame (e.g. an `auth.vendor.com` frame inside `shop.com`) is
  matched against `vendor.com`, and the phone prompt shows both names. A frame
  whose domain matches neither the top page nor any item never fills
  automatically.
- No match means no suggestion. The user can still search the vault and fill.
  When the domain doesn't match the item, the phone shows a full-screen warning
  with both domains, and the extension adds the new domain to the item only if
  the user ticks a box for it. This is where phishing gets stopped, so the
  warning must be hard to tap through.
- Internationalised domains are always compared and displayed in punycode
  (`xn--`) form on the phone prompt as well as Unicode.

### 3.3 Talking to the dongle or phone

| Option | Works in | Notes |
|---|---|---|
| **A. WebHID to a new vendor-defined HID interface** on the dongle (usage page 0xFF00–0xFFFF) | Chrome, Edge (desktop) | Chrome blocks WebHID access to keyboard/mouse collections and to FIDO devices [HID][HIDBL], so we cannot reuse the existing interfaces. We have to add a 5th interface with a vendor usage page. Extension service workers can use WebHID from Chrome 117, but `requestDevice()` must be called from an extension page after a click; the worker then uses `getDevices()` [EXTHID]. No driver install. Not available in Firefox, Safari or on Android. |
| B. WebUSB to a vendor-class (0xFF) interface | Chrome, Edge | WebUSB refuses to claim protected classes, including HID (0x03) [USB], so this too needs a new non-HID interface. On Windows it needs WinUSB binding via MS OS 2.0 descriptors. More work than A for no gain. |
| **C. Native messaging to a desktop helper** | Chrome, Edge, Firefox, Safari (via the containing app) | `chrome.runtime.connectNative` with a host manifest that lists our extension ID [NM]. The helper talks to the dongle through OS HID APIs, which have no browser blocklist. Needs the helper installed (section 4). |
| D. Through the phone over the network | Any browser | The extension pairs with the phone by QR code and messages go end to end encrypted through a relay we operate. Works with no dongle. But secrets then cross the internet and we would be running a relay service. Not recommended to start. |

Recommendation: A for the first Chrome/Edge release, C once the helper exists,
D only if customers need fill without the dongle.

### 3.4 Fill flow (A or C)

1. User focuses a detected field. The extension shows a small inline icon. Clicking it sends
   `FILL_REQUEST{origin, frame_origin, field_kind, item_hint, nonce}` to the dongle.
2. Dongle forwards over BLE to the phone. Phone shows: *"Password for
   alex@ on github.com → 'Work Mac'?"* plus Face ID (configurable per item).
3. Phone decrypts the item and sends it to the dongle in an app-layer encrypted
   frame (key agreed at pairing, so BLE link security is not the only
   protection).
4. The dongle LED blinks. The user presses the button within 10 s. The press
   must come *after* the request arrives (the same freshness rule as FIDO user
   presence in `fido2_usb.c`), and one press is good for one fill.
5. Two ways to deliver:
   - **Type (default):** the extension refocuses the field and reports "ready",
     and the dongle types. The extension watches `blur`/`visibilitychange`/
     navigation and sends `ABORT` the moment focus leaves; the dongle stops
     between keys and sends an all-keys-up report.
   - **DOM fill (optional, faster, needed for some React forms that ignore
     synthetic focus):** the dongle returns the secret to the extension over the
     vendor interface. The extension sets the value and dispatches `input` and
     `change` events. The secret is then in browser memory, as with any manager.
6. The extension reports success or failure. The phone writes the audit entry
   (section 10).

## 4. Method 2: desktop helper using OS accessibility

Covers native apps (Slack desktop, VPN clients, Steam, `sudo` prompts in
Terminal) and browsers without the extension.

**macOS.** A signed menu-bar app the user grants Accessibility access
(`AXIsProcessTrustedWithOptions`) [AXT]. It reads the focused element through the
system-wide `AXUIElement` and its `kAXFocusedUIElementAttribute`. A password
field has subrole `AXSecureTextField` (`kAXSecureTextFieldSubrole`) [AXS]. The
helper can read the role, frame and owning app (bundle ID, signing team) but
not the value of a secure field, which is what we want. To get the browser URL,
it reads the address bar through AX, or asks Safari/Chrome by Apple Events
(`URL of active tab`, which needs a separate Automation permission). Both are
weaker than an extension, because the address bar text is what the browser
displays and can lag behind navigation.

When a secure field is focused, macOS turns on Secure Event Input. That stops
other apps from watching keystrokes. It does not stop a real USB keyboard, and
the dongle is one. Typing works. The helper must check that the field is still
focused before and after typing, and watch focus-change notifications
(`kAXFocusedUIElementChangedNotification`) so it can abort.

macOS also lets a Mac app ship an `ASCredentialProviderExtension` that supplies
passwords to Safari and apps through the system AutoFill UI, with the OS
providing the domain [ASC]. That is a cleaner path for Safari on Mac than
reading AX, and we should evaluate it alongside the helper.

**Windows.** UI Automation: listen for focus-changed events, and treat an
element with `ControlType=Edit` and `UIA_IsPasswordPropertyId = true` as a
password field [UIA]. Browser URLs come from the address bar's UIA value, which
is fragile across browser versions. Process name and Authenticode signer
identify native apps. The UAC prompt and the Ctrl+Alt+Del screen run on the
secure desktop, where the helper sees nothing. The dongle can still type there
because it is a physical keyboard. Those fills are treated like section 6.

**App matching.** Native-app items match on bundle ID / signer, not window
titles, because any app can set any title.

## 5. Method 3: phone camera reading the address bar

For machines where nothing can be installed (a library PC, a locked-down work
laptop, a TV). The user points the phone at the screen. On-device OCR (Vision)
finds the address bar, reduces the text to a registrable domain with the same
PSL code, and suggests matching items.

**Why this is not phishing protection:**
- **Homoglyphs.** `аpple.com` with a Cyrillic "а" looks the same on screen and
  to OCR. Chrome shows punycode for many mixed-script names but not all of them
  [IDN], and other browsers have different rules.
- **Fake address bars.** "Browser-in-the-browser" pages draw a complete fake
  window, address bar included, inside the page [BITB]. A full-screen page or a
  picture-in-picture video can show any URL anywhere. The camera reads pixels,
  and the attacker controls the pixels.
- **OCR errors.** `rn`/`m`, `l`/`1`/`I`, `0`/`O`, and dropped dots. Errors can
  turn a correct site into no match, or in principle a look-alike into a match.
- **Wrong screen region or stale state.** The address bar may show the page
  you came from, or another window's bar, and the camera can't see which field
  is focused.

**How we present it:** a "Read from screen" result labelled *"Not verified:
check the address yourself."* We show the domain we read in large text with
the matching item's saved domain next to it. A grey "looks the same" badge
appears only on an exact match. Nothing gets picked when OCR confidence is low,
and there is never a green padlock or the word "safe". Camera-sourced fills are
logged as `origin_source=ocr_unverified`. The user still presses the dongle
button, and typing stops if they press it again. Because nothing tells us about
focus, typing has to be quick (section 7 limits) and the phone shows a large
Stop button while it types.

The plain fallback below the camera is today's flow: the user picks an item on
the phone, and it's logged as `origin_source=none`.

## 6. Method 4: iOS / Android native AutoFill provider

This makes the vault fill on the phone itself, and gives the phone app a proper
item list in place of borrowing iCloud Keychain through a text field.

- **iOS/iPadOS/macOS:** an `ASCredentialProviderExtension`. The OS passes
  `ASCredentialServiceIdentifier`s (domain or URL) and does the domain matching.
  Passwords are supported since iOS 12, passkeys since iOS 17, and one-time codes
  since iOS 18 (`ASOneTimeCodeCredential`) [ASC][ASOTC]. HID-HOP's FIDO2 key is a
  separate thing: a hardware authenticator, not a synced passkey provider.
- **Android:** an `AutofillService` for apps and older browsers, plus Credential
  Manager provider support for passwords and passkeys [AND][ANDCM]. Android
  can't use the dongle through WebHID, so on Android the dongle is reached only
  over BLE from the app.

The existing "Type Password" sheet changes from "iOS AutoFill into a text field,
then type" to "pick a HID-HOP item, then send to the dongle". Keep the old path
for importing from iCloud Keychain.

## 7. Typing safety rules

These apply to every method, and the firmware enforces them where it can.

1. **A fresh button press for every fill.** The press must come after the
   request, and one press is used up by one fill. A phone tap alone never
   produces keystrokes. The current `sendText()` path has to be routed through
   this.
2. **Never press Enter automatically.** Default off with no setting to turn it
   on for passwords. If focus has moved to a chat box, typed-but-unsent text can
   be deleted, while Enter sends the password to everyone in the channel.
   Username→Tab→password ("fill both") is allowed only when the extension or
   helper has confirmed both fields.
3. **Abort when focus leaves** (extension/helper): stop between keys, send an
   all-keys-up report, and log the fill as aborted with the number of characters
   typed. Pressing the dongle button while it is typing also aborts.
4. **Release all keys** at the end and on any error or BLE drop, so no modifier
   is left held. The firmware already sends press and release as a pair for
   each character. Keep that, and add a watchdog: if a frame stalls, release
   everything.
5. **Rate limits** (enforced by the dongle): one fill in flight at a time;
   at most 6 fills a minute and 30 an hour before the phone has to unlock again;
   after 3 denied or timed-out requests in a row, a 60 s lockout. The numbers
   are a starting point.
6. **Maximum length:** 128 characters per secret. Longer ones are refused, not
   cut short. Frames are split at 64 bytes (`MAX_KEYBOARD_PAYLOAD`). At about
   20 ms per key, 64 characters take around 1.5 s with BLE overhead.
7. **Never drop characters silently.** Today `hid_keyboard_type` skips any
   character it can't map. In fill mode, the whole secret must be checked against
   the active layout *before the first key is sent*, and the fill refused if any
   character can't be typed.
8. **Caps Lock:** read the host LED state (`CMD_GET_KBD_LEDS`) before typing.
   If Caps Lock is on, either swap Shift on letters or toggle Caps Lock off, type,
   and toggle it back on. Do the same with Num Lock when typing on the keypad.

### Keyboard layouts

HID keycodes are key *positions*, and the host's layout decides which
character each one produces. The current US table types `z` as `y` on German
QWERTZ. On French AZERTY the digits need Shift and `a`/`q` swap. On Dvorak
almost every key comes out wrong. Most symbols move between layouts, and some
need AltGr. A password typed on the wrong layout fails at best. At worst a
*new* password is saved wrong and the user is locked out.

`CMD_KEYBOARD_UNICODE` does **not** solve this for passwords:
- It types its hex digits as US keycodes, so on AZERTY the digits are shifted
  and entry breaks for Linux and Windows. macOS uses its own "Unicode Hex Input"
  layout, but that layout has to be the active one.
- Windows hex entry needs WinCompose or the `EnableHexNumpad` registry value.
- It doesn't work in pre-boot screens or text consoles, and probably not on the
  Windows secure desktop. Behaviour inside password fields on each OS is
  untested: password fields often turn input methods off.
- It sends about 6–10 reports per character.

Use it only for non-ASCII characters in normal text fields, and only after
testing it on that host.

**The fix is a layout setting for each host.** Each paired computer gets a
profile on the phone ("Work Mac: German"). The phone maps each character to
`(usage, modifiers incl. AltGr)` for that layout and sends a raw key sequence
(new command, e.g. `CMD_KEYBOARD_KEYSEQ`: list of usage + modifier byte). The
dongle stays layout-agnostic. How the profile gets set:
- Extension: `navigator.keyboard.getLayoutMap()` gives the active layout in
  Chromium [KBMAP]. Send it with each request so the layout is correct every
  time.
- macOS helper: `TISCopyCurrentKeyboardLayoutInputSource`. Windows helper:
  `GetKeyboardLayout`.
- No software: the user picks the layout. A one-time test types a known string
  into a text editor, and the user confirms it on the phone or the camera reads
  it.

**Generator default:** generated passwords default to 20+ characters from
`[A-Za-z0-9]` (about 119 bits). They type correctly on any Latin layout once
the layout is right, and are safe in pre-boot screens. Symbols are opt-in, for
sites that require them.

## 8. TOTP

- **Who holds the secret:** the TOTP seed is a vault item on the phone. The
  phone computes RFC 6238 codes [TOTP] using its network-synced clock. The dongle
  has no battery-backed clock and its uptime resets when unplugged, so it can't
  keep time itself.
- **Optional later "hardware TOTP":** keep the seed only on the dongle (in the
  ATECC608B on Stick A, not in plain nRF flash) and have the phone send the time
  step. YubiKey OATH works the same way: the host supplies the time. The
  dongle should refuse time steps that go backwards or jump more than ±1 day
  from the last one it saw, which stops a compromised phone from collecting
  future codes. This is worth doing only once the secure element and APPROTECT
  are in place.
- **Typing:** digits only. Fill rules are the same as for passwords, with a
  button press. Fields marked `one-time-code` or split into single-digit inputs
  are found by the extension. Typing handles split inputs that move to the next
  box on their own better than DOM fill does. Keypad digits avoid AZERTY's
  shifted number row, but Num Lock must be on (read the LED state). If fewer
  than 5 s remain in the 30 s window, wait for the next code. Never press Enter.
- Where a site supports passkeys or security keys, say so on the phone: FIDO2
  stops phishing and TOTP doesn't.

## 9. Pre-boot disk unlock (BitLocker, FileVault, LUKS)

The dongle works here because it's a USB boot-protocol keyboard powered from the
port. The phone link over BLE doesn't depend on the host OS.

- No software runs and there is no URL. The user picks a "Disk unlock: Work
  laptop" item, gets a Face ID check every time (not configurable), and presses
  the button.
- **BitLocker:** enhanced PINs allow letters, symbols and spaces, up to 20
  characters. Microsoft warns that not all characters work before boot on every
  PC [BL]. Admins and testers report that the pre-boot screen uses the US
  layout whatever layout Windows uses [BL4S]. Typing with the US layout is
  probably correct here. Confirm on real hardware.
- **FileVault (Apple Silicon/T2):** the unlock screen uses the layout chosen at
  the login window, and Unicode Hex Input isn't there. Use the host profile's
  layout. Open question: does the macOS approval prompt for new USB accessories
  appear, or block the dongle, at the FileVault screen?
- **LUKS:** the initramfs keymap is often US unless set up otherwise. This
  is a per-host setting.
- Any character that can't be mapped makes the fill fail before the first key
  (rule 7). Locking someone out of their disk is the worst outcome we can cause.

## 10. Audit log entry for each fill

Written by the phone, append-only and hash-chained, kept in the customer's
iCloud and visible to them. **Never the secret, its length, or a hash of it.**

| Field | Example / notes |
|---|---|
| `ts` | phone time, UTC |
| `dongle_id`, `dongle_fill_counter` | dongle serial; counter that only goes up and is kept on the dongle, so gaps in the log can be detected |
| `phone_id` | the device that approved |
| `host_profile` | "Work Mac" (user label) and layout used |
| `item_id`, `item_title`, `field` | `password` / `username` / `totp` / `disk_unlock` |
| `method` | `extension` / `helper` / `camera` / `manual` / `autofill_provider` / `preboot` |
| `origin`, `frame_origin` | as reported, e.g. `https://github.com` |
| `origin_source` | `browser_verified` / `accessibility` / `ocr_unverified` / `none` |
| `match` | `exact` / `registrable_domain` / `user_override_mismatch` / `n/a` |
| `user_verification` | `face_id` / `passcode` / `none(quick item)` |
| `button_press` | `confirmed` / `timeout` |
| `delivery` | `typed` / `dom_fill` |
| `outcome` | `complete` / `aborted_focus` / `aborted_user` / `refused_unmappable` / `rate_limited` / `ble_lost` |

The dongle signs `(counter, item_id hash, outcome)` with its device key, and the
phone adds that signature to the entry. Then a record can't be made up later
without the dongle.

## 11. Comparison with 1Password

| Capability | 1Password | HID-HOP (this design) |
|---|---|---|
| Browser fill with domain matching | Yes, mature, all major browsers | Planned, Chrome/Edge first (WebHID), others need the helper |
| Native desktop app fill | Yes (Universal Autofill on Mac; Quick Access) | Helper via AX/UIA, planned |
| Phone app/browser fill | Yes | Credential provider, planned |
| Machine with nothing installed | No, read it on the phone and type by hand | **Yes**, the dongle types; camera helps pick the item (unverified) |
| UAC / secure desktop / pre-boot disk unlock | No | **Yes**, it's a real keyboard |
| Bulk exposure if the host is compromised while unlocked | Whole unlocked vault is in app memory | One item per phone approval and button press |
| Phishing resistance | Domain match in extension | Same in extension; **none** in camera/manual modes |
| TOTP | Yes | Yes (phone-held; later dongle-held) |
| Passkeys | Synced passkey provider | Hardware FIDO2 key (not synced, dev-grade until secure element) |
| Sharing, families, teams, admin | Yes | Not designed |
| Breach / weak-password monitoring | Watchtower | Not designed |
| CLI, SSH agent, secrets automation | Yes | No |
| Per-fill audit visible to user | Business plans: activity log | Every fill, all tiers |
| Windows/Linux/web vault access | Yes | iCloud vault means no access from Android or a web vault without extra work (open question) |
| Speed | Instant DOM fill | DOM fill instant; typing ~1–2 s plus a button press |

## 12. Phased plan

1. **Harden today's path** (firmware + iOS): fill mode with a button press per
   fill, checking every character before typing, all-keys-up watchdog, Caps Lock
   check, rate limits, fill counter, audit entries with `method=manual`. Add
   `CMD_KEYBOARD_KEYSEQ` and host layout profiles (US, UK, DE, FR, ES, Nordic,
   Dvorak). Replace the iCloud-Keychain text-field trick with vault items.
2. **TOTP on the phone** with typed codes, plus pre-boot items. Test on real
   BitLocker, FileVault and LUKS machines.
3. **Chrome/Edge extension** with a 5th vendor HID interface, PSL matching,
   frame rules, focus-loss abort, and `getLayoutMap()`.
4. **iOS credential provider**, then Android AutofillService / Credential
   Manager.
5. **macOS helper** (AX + native messaging + IOKit HID), evaluated against a
   macOS credential provider for Safari. Then the Windows helper (UIA).
6. **Camera "read from screen"** with the warnings above.
7. **Hardware TOTP and dongle-signed audit**, once Stick A's ATECC608B and
   APPROTECT/secure boot are working.

## 13. Open questions

1. Is the dongle button usable for fill confirmation on the current Raytac
   board? `sw0` is mapped to P0.18, which is also the reset pin (see HANDOFF). On
   Stick A it is P1.09.
2. Android and any non-Apple computer: how do they read a vault stored in
   iCloud (CloudKit Web Services? a second sync target?)
3. Do we accept DOM fill (secret in browser memory) as an option, or type only?
4. Do we run a relay for option D, or never?
5. Should Face ID be required for every fill, or only for items marked
   sensitive? (The button press is always required.)
6. Does `CMD_KEYBOARD_UNICODE` work at all inside password fields on macOS,
   Windows and Linux? Untested.
7. On Apple Silicon laptops, does the USB accessory approval prompt affect the
   dongle at the FileVault screen or after re-pairing?
8. Exact rate-limit numbers, and whether "quick" items may skip the phone prompt.
9. The BLE command channel is gated by the session PIN. Is that, plus an
   app-layer key agreed at pairing, enough to protect secrets in transit to the
   dongle, or do fill payloads need their own pairing ceremony?

## References

- [WHATWG] HTML autofill tokens: https://html.spec.whatwg.org/multipage/form-control-infrastructure.html#autofill
- [PSL] Public Suffix List: https://publicsuffix.org/
- [CS] Content scripts manifest (`all_frames`, `match_origin_as_fallback`): https://developer.chrome.com/docs/extensions/reference/manifest/content-scripts
- [MSG] `runtime.MessageSender`: https://developer.chrome.com/docs/extensions/reference/api/runtime#type-MessageSender
- [HID] WebHID (blocked keyboard/mouse collections, FIDO devices blocked): https://developer.chrome.com/docs/capabilities/hid
- [HIDBL] Chromium HID blocklist: https://source.chromium.org/chromium/chromium/src/+/main:services/device/public/cpp/hid/hid_blocklist.cc
- [EXTHID] WebHID in extensions (Chrome 117+, requestDevice not in service worker): https://developer.chrome.com/docs/extensions/how-to/web-platform/webhid
- [USB] WebUSB spec, protected interface classes: https://wicg.github.io/webusb/#protected-interface-classes
- [NM] Native messaging: https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
- [KBMAP] Keyboard.getLayoutMap(): https://developer.mozilla.org/en-US/docs/Web/API/Keyboard/getLayoutMap
- [CLICKJACK] DOM-based extension clickjacking (M. Tóth, 2025): https://marektoth.com/blog/dom-based-extension-clickjacking/
- [AXT] AXIsProcessTrustedWithOptions: https://developer.apple.com/documentation/applicationservices/1459186-axisprocesstrustedwithoptions
- [AXS] kAXSecureTextFieldSubrole: https://developer.apple.com/documentation/applicationservices/kaxsecuretextfieldsubrole
- [UIA] UI Automation property IDs (IsPassword): https://learn.microsoft.com/en-us/windows/win32/winauto/uiauto-automation-element-propids
- [ASC] ASCredentialProviderViewController: https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller
- [ASOTC] ASOneTimeCodeCredential: https://developer.apple.com/documentation/authenticationservices/asonetimecodecredential
- [AND] Android autofill services: https://developer.android.com/identity/autofill/autofill-services
- [ANDCM] Android Credential Manager: https://developer.android.com/identity/credential-manager
- [TOTP] RFC 6238: https://www.rfc-editor.org/rfc/rfc6238 (HOTP, RFC 4226: https://www.rfc-editor.org/rfc/rfc4226)
- [IDN] Chromium IDN display policy: https://chromium.googlesource.com/chromium/src/+/main/docs/idn.md
- [BITB] Browser-in-the-browser: https://mrd0x.com/browser-in-the-browser-phishing-attack/
- [BL] Configure BitLocker (enhanced PINs, pre-boot character support): https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/configure ; BitLocker FAQ: https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/faq
- [BL4S] Pre-boot uses US layout (third-party report): https://4sysops.com/archives/secure-bitlocker-key-with-a-pin/
