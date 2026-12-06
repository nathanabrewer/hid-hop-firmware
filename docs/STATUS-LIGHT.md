# Status light: settings, appearance and protocol

Written 2026-12-01. What the two LEDs of a Stick A ("HID-HOP Pro") show, the
two settings a person can change, where the settings are kept, and the
commands that read and change them. This is the contract between the firmware
and the iOS app.

Status, in the words of `GOALS.md`: **built and host-tested. Not yet seen on
a board: no stick has run this firmware, and no phone has sent these
commands.** The brightness levels below are the numbers in the code; how the
dimmer ones look on the real LEDs has not been judged by eye.

The feature exists only in builds with `CONFIG_HIDHOP_STATUS_LIGHT` (on for
`hidhop_stick_a`, off for the Raytac and XIAO boards, which keep their
blinking single-LED scheme). Two states reach the single-LED boards too.
While only the phone's own request waits for a press, their LED shows two
short blinks and a pause (150 ms on, 150 off, 150 on, 550 off), a rhythm
none of their other states uses. A key slot erase from the phone shows the
same rhythm there; on those boards only its long hold sets it apart. Once
the button has been held long enough that letting go forgets every phone,
their LED, which otherwise always blinks, stays on until it is let go; this
comes before the phone's wait, as it does on the Stick A.

## The two settings

**Light mode**

| Value | Name | What the stick shows |
|---|---|---|
| 0 | `normal` | The appearance the board shipped with. The default. |
| 1 | `dim` | The same patterns at half the level, which is a quarter of the light. |
| 2 | `quiet` | Nothing while idle or connected. Lights only for the moments that need the person: pairing window open, a press wanted (by a computer or by the phone, including an erase's hold), button held long enough to forget every phone, error. Those are shown at normal brightness. |
| 3 | `dark` | Nothing from the application firmware, with one exception: the warning that letting go of the button now forgets every phone. |

**Motion**

| Value | Name | What it does |
|---|---|---|
| 0 | `on` | Patterns may blink, breathe and alternate. The default. |
| 1 | `reduced` | Nothing changes over time. Every animated state becomes a steady light of its own (table below). For people who are sensitive to flicker. |

The two are independent: any mode with either motion setting.

## What each state looks like

The stick shows one state at a time, the first of these that applies:
error, button held to forget, touch wanted, the phone's erase wants its
hold, the phone's request wants a press, pairing window open, phone
connected and unlocked, phone connected but not yet unlocked, no phone.

"Button held to forget" is shown from the moment the button has been held
10 seconds until it is let go: letting go then deletes every stored phone
(`PAIRING.md`). Letting go before it appears does not. It comes before
every wait: a wait that begins while the button is already held must not
hide the warning.

"Touch wanted" is a computer's security-key request waiting for a press.
"The phone's request wants a press" is the phone's own request (setting or
changing the PIN from the app) waiting for one, while no computer's request
does; a press then goes to the phone. If both wait, the stick shows touch
wanted, and a press goes to neither: the phone is told another program is
asking for a press, and the computer's request is cancelled.

"The phone's erase wants its hold" is a key slot erase asked for by the
phone (`audit-log-and-slots.md`), waiting for the button to be held for 3
seconds or more; a short press cancels it. It is the one phone request that
destroys something, so it has a look of its own that no other state uses.
The phone's other key slot changes (create, make active) show "the phone's
request wants a press". A computer's request that starts waiting cancels
either.

Levels are parts per thousand of full drive, written `W` for the white LED
and `R` for the red. The driver squares the level before setting the PWM
duty, so half the level is a quarter of the light.

### Motion on

| State | `normal` | `dim` | `quiet` | `dark` |
|---|---|---|---|---|
| Start-up error | R 1000, steady | R 500, steady | R 1000, steady | off |
| Button held to forget | R 1000, fast flash (100 ms on, 100 ms off) | R 500, fast flash | R 1000, fast flash | R 1000, fast flash |
| Security-key touch wanted | W 1000, blinking (150 ms on, 150 ms off) | W 500, blinking | W 1000, blinking | off |
| The phone's erase wants its hold | R 1000, the phone's rhythm (150 on, 150 off, 150 on, 550 off) | R 500, same rhythm | R 1000, same rhythm | off |
| The phone's request wants a press | W 300, two blinks and a pause (150 on, 150 off, 150 on, 550 off) | W 150, same rhythm | W 300, same rhythm | off |
| Pairing window open | W 300 and R 400 alternating (250 ms each) | W 150 and R 200 alternating | W 300 and R 400 alternating | off |
| Phone connected and unlocked | W 120, steady | W 60, steady | off | off |
| Phone connected, not unlocked | W breathing 50 to 300 over 2.4 s | W breathing 25 to 150 | off | off |
| No phone connected | R 60, steady | R 30, steady | off | off |

The `normal` column is exactly what the firmware showed before the settings
existed, apart from the three rows added later (held to forget and the
phone's two waits); the host test compares the two millisecond by
millisecond for every input but those.

### Motion reduced

| State | `normal` | `dim` | `quiet` | `dark` |
|---|---|---|---|---|
| Start-up error | R 1000 | R 500 | R 1000 | off |
| Button held to forget | W 300 and R 400 together | W 150 and R 200 | W 300 and R 400 | W 300 and R 400 |
| Security-key touch wanted | W 1000 and R 1000 together | W 500 and R 500 | W 1000 and R 1000 | off |
| The phone's erase wants its hold | W 300 and R 1000 together | W 150 and R 500 | W 300 and R 1000 | off |
| The phone's request wants a press | W 300 | W 150 | W 300 | off |
| Pairing window open | R 400 | R 200 | R 400 | off |
| Phone connected and unlocked | W 120 | W 60 | off | off |
| Phone connected, not unlocked | W 120 and R 60 together | W 60 and R 30 | off | off |
| No phone connected | R 60 | R 30 | off | off |

All steady. Why these:

- Two LEDs give three colours: white, red, both. Nine states do not fit in
  three colours, so a colour is used again only at levels that are far
  apart: where two looks light the same LEDs, each LED is either at the
  same level in both or at least 2.5 times the level (which is over six
  times the light), never at two levels that are close. (Requiring every
  LED to be apart, as the tables did with fewer states, leaves no visible
  level for a fourth look with both LEDs lit.)
- **Touch wanted and pairing differ in colour, not only in brightness.** A
  press of the button during one means something different from a press
  during the other, so these are the two that must not be mistaken: both
  LEDs bright against red alone.
- **A press for a computer and a press for the phone differ in colour too**:
  both LEDs against white alone (and, with motion on, a bright quick blink
  against a medium double blink). A person whom the app asks to press can
  see whether the press would go to the phone; if the light shows a
  computer's request, the press would not.
- **An erase differs in colour from the phone's other requests and from
  pairing**: red against white with motion on, white with bright red added
  against white alone when motion is reduced. Both LEDs at the same time
  now appear in four looks (W 120 and R 60, W 300 and R 400, W 300 and
  R 1000, W 1000 and R 1000); any two of them have one LED at least 2.5
  times apart and the other at the same level or as far apart.
- **Held to forget and pairing differ in colour.** Letting go of the
  button opens the pairing window after 2 seconds and forgets every phone
  after 10, so the change at 10 seconds is to both LEDs, against pairing's
  red alone.
- **Held to forget and the erase wait differ** in red with motion reduced
  (medium against bright) and in rhythm with motion on (a fast flash
  against two blinks and a pause). A phone's erase can start waiting while
  the button is already held for something else; at 10 seconds the light
  must still change visibly to the forget warning. The other way round
  cannot happen: a press that begins while a computer's or the phone's
  wait is showing, or within 3 seconds after a key slot wait ends, never
  arms the forget warning and never opens pairing (`button_handler` in
  `src/main.c`). A press made for an erase therefore never becomes a
  forget, and the person's own hold is what tells ERASE and FORGET apart;
  the two looks only have to differ for a hold that began before the erase
  asked.
- The two idle looks are unchanged (dim white, dim red). "Connected but not
  yet unlocked" is both of them at once, dim: it sits between the other two.
- Red alone at three levels (60, 400, 1000) is the weakest part of the
  table. The three are told apart by when they occur as much as by level:
  the pairing level appears only for the 30 seconds after the button was
  held, and the error level only on a stick that failed to start.
- **White alone at full brightness is never used**, in any mode or motion
  setting. That is what the bootloader shows in USB update mode, and the
  application must not look like it. This is why "touch wanted" is both LEDs
  and not simply the steady form of its bright white blink. White alone
  steady goes no higher than W 300 (the phone's wait), which is over ten
  times less light than full.

## Limits

Stated plainly, because a person who changes these settings should know what
they do not cover.

1. **Update mode is outside these settings.** In USB update mode the white
   LED is on, steady, at full brightness, whatever is stored here. That light
   comes from the bootloader (`USB-UPDATES.md`), which does not read the
   application's configuration. A stick set to `dark` still shows it.
2. **In `dark` mode the stick gives no sign that it wants something.** When a
   security-key request or the phone's request is waiting for a press, and
   while the pairing window is open, nothing is lit. Both still work exactly as before: the press is
   accepted, the phone can pair. Only the light is off. The app says this at
   the moment `dark` is chosen and asks for confirmation. `quiet` keeps both
   of those lights and is the mode to choose for "no light unless I am
   needed". The one light `dark` still shows is "button held to forget":
   letting go then removes every phone the stick trusts, and that should
   never happen without a warning.
3. **`dark` covers every other LED path in the application**, not only the
   status light: the start-up blinks and the start-up error light (below), and the
   GPIO LED commands (`CMD_GPIO_SET_LED`, the serial `gpio_led` family, mesh
   LED messages), which on this board switch the same two LEDs. A request to
   switch an LED on is refused while the stick is dark, and anything those
   commands had left on is switched off when `dark` is chosen.
4. **Start-up.** Before the main loop the firmware uses the LEDs as plain
   outputs, full drive or nothing:
   - *Progress blinks* (1, 2, 3 and 4 blinks as start-up passes its stages).
     They can be neither dimmed nor made steady, so they are shown **only
     with `normal` and motion `on`**. With any other setting they are left
     out; the time they take is still spent, so start-up runs to the same
     schedule in every mode.
   - The settings are part of the configuration record, so nothing is known
     about them until `config_init()` has run. The first blink ("passed GPIO
     init") used to come before that. On this board it now comes straight
     after, where it can respect the setting. With the defaults the sequence
     seen is the same (1, 2, 3, 4). What is lost: a stick that stops *inside*
     `config_init()` used to have blinked once and now shows nothing.
   - *Start-up error light* (red, full, steady, when the security module, USB
     or Bluetooth fails to start): shown in every mode except `dark`. It is
     full drive even in `dim`.
   - **Nothing is lit by the application before the settings are loaded.**
     The one exception is a development option, `CONFIG_DEBUG_BOOT_BLINKS`,
     which blinks from the earliest boot stages by writing to the pins
     directly. It is off in every build described here and does not follow
     the settings.
5. **A corrupted or erased configuration record means the defaults.** If the
   record fails its checksum the stick starts as new (`normal`, motion on),
   as it does for its name and PIN. Nothing else resets the light: the way
   back from `dark` is the app, or `light_set` on the serial console.
6. **Brightness in `dim` is fixed** at half the level of `normal`. There is
   no slider.

## Where the settings are kept

On the stick, in the configuration record (`src/config.c`), so they hold on
any computer and with any phone.

Eight of the record's sixteen reserved bytes, `_reserved[2..9]`:

| Byte | Meaning |
|---|---|
| 0 | mode (table above) |
| 1 | flags: bit 0 = motion reduced; bits 1 to 7 not assigned |
| 2 to 7 | one byte for each of the first six states (error, touch, pairing, unlocked, locked, no phone), set aside for a per-state appearance (pattern, colour). `0` = the built-in appearance of the mode. Not interpreted yet. The phone's wait, the erase wait and "held to forget", added later, have no byte and keep their built-in looks. |

- The record's size, version (`0x0002`) and checksum rule are unchanged. A
  record written by earlier firmware holds zero in these bytes, and all zero
  means `normal`, motion on, built-in appearances: **an older record loads as
  it is, with the defaults**, and nothing is rewritten at start-up.
- Bytes and bits this firmware does not interpret are kept as found whenever
  the record is rewritten. A later firmware can give them meaning without
  changing the layout, and they survive a spell on this one.
- A mode value this firmware does not know (from a later firmware) reads as
  `normal`.
- A new setting takes effect only once it has been stored. If the write
  fails, the old setting stays in force and the answer says so; the stick
  never shows one thing now and another after the next power-up.
- **Other boards.** The record is common to all boards. The Raytac and XIAO
  builds carry these eight bytes through loads and saves and never read
  them; on those boards they are always zero, as before.

## Bluetooth commands

On the existing command characteristic, inside an authenticated session
(bonded link, access PIN verified), like every other privileged command.
Frames use the existing header (`type`, `length`).

| Type | Name | Direction | Payload |
|---|---|---|---|
| `0xEE` | `CMD_LIGHT_GET` | app to stick | none |
| `0xEF` | `CMD_LIGHT_SET` | app to stick | `mode` u8, `motion` u8 |
| `0xF0` | `CMD_LIGHT_STATE` | stick to app | `status` u8, `mode` u8, `motion` u8 |

**Requests are exact.** `CMD_LIGHT_GET` is 2 bytes (`EE 00`).
`CMD_LIGHT_SET` is 4 bytes (`EF 02 <mode> <motion>`), `mode` 0 to 3,
`motion` 0 or 1. The header's `length` must equal the bytes that follow. A
frame of any other length, or with any other value, changes nothing and is
answered with status `0x06`.

**The answer is always the settings in force**, after the request was
handled: the new ones after a successful set, the old ones after a refused
or failed one. The app shows what this frame says, not what it asked for.
It is sent at once, to the connection that asked (a set first waits for the
record to be written, about a tenth of a second).

| `status` | Meaning |
|---|---|
| `0x00` | OK |
| `0x05` | Not saved: the record could not be written. Nothing changed. |
| `0x06` | Bad request (length or value). Nothing changed. |

Examples:

```
get                       EE 00         ->  F0 03 00 00 00   (normal, motion on)
set quiet, reduced        EF 02 02 01   ->  F0 03 00 02 01
set mode 4 (undefined)    EF 02 04 00   ->  F0 03 06 02 01   (refused; still quiet, reduced)
set, one byte short       EF 01 03      ->  F0 03 06 02 01
```

### How the app knows a stick has the settings

The app sends `CMD_LIGHT_GET` once a session is up. Firmware without the
feature (the Raytac and XIAO builds, and Stick A firmware before 1.1.3)
answers with the existing error reply, `E0 02 01 EE` (`01` = unknown
command), and the app then shows no status light controls. There is no
separate capability flag to get out of step with the truth.

Outside a session every firmware answers `E0 02 03 EE` (`03` = verify the
PIN first). That says nothing about the feature; the app asks again after
the next unlock.

### Who may change the settings

Only a phone holding the PIN-unlocked session. The two request types are not
on the list of commands allowed before authentication
(`src/security.c`), and `scripts/check_status_light.sh` fails if they are
added to it. The settings change how the stick looks and nothing else: the
button press a security-key request needs, the pairing window and every
other protection behave the same in all modes.

## Serial bench commands

On the USB serial console, one JSON object per line. No session is involved:
the console is a development interface. They exist only in builds with the
status light, and not in the secure element provisioning image.

```
{"cmd":"light_get"}
{"cmd":"light_set","mode":"quiet","motion":"reduced"}
```

`mode` is `normal`, `dim`, `quiet` or `dark`; `motion` is `on` or `reduced`.
Either may be left out of `light_set` and then keeps its value. Both commands
answer with the settings in force:

```
{"event":"light","mode":"quiet","motion":"reduced"}
```

A request that was not carried out adds the reason and reports the unchanged
settings:

```
{"event":"light","mode":"quiet","motion":"reduced","error":"mode must be normal, dim, quiet or dark"}
```

## Tests

`scripts/check_status_light.sh` (host, no hardware) builds
`src/status_light_logic.c` with the system compiler and runs
`tests/status_light/logic_test.c`:

- every state in every mode with motion on and with motion reduced, against
  the tables above;
- the default settings against a copy of the light as it was before the
  settings existed, for every combination of inputs without the three
  added later (the phone's two waits and held to forget), at every
  millisecond of
  several whole cycles, from start-up and around the 25-day, 50-day and
  ten-year marks;
- `dark` gives no light for any input and any stored motion byte, except
  the forget warning, which it shows as `quiet` does;
- with motion reduced the output never changes over time, the nine states
  all look different (two looks lighting the same LEDs have each LED at the
  same level or at least 2.5 times apart), touch and pairing differ in
  colour, touch and the phone's wait differ in colour, the erase wait
  differs in colour from the phone's wait and from pairing, held to forget
  differs in colour from pairing and by 2.5 times in red from the erase
  wait, and white alone never goes above W 300;
- with motion on, the erase wait never lights white and differs from every
  other state over a whole cycle;
- `dim` is half of `normal` at every instant; `quiet` equals `normal` for the
  six states that need the person and is off otherwise;
- the stored bytes (an old record, round trips, unknown values, bytes kept);
- the request and answer frames, including every wrong length and every
  undefined value.

It then checks the structure those results rest on: the logic has no Zephyr
dependency, the device side shows only what the logic returns, the commands
are compiled only with the light, and they are not exempt from the session
check.

Files: `inc/status_light_logic.h`, `src/status_light_logic.c` (decisions,
stored form, frames; no hardware dependency), `inc/status_light.h`,
`src/status_light.c` (PWM, clock, settings in force),
`tests/status_light/logic_test.c`, `scripts/check_status_light.sh`.
