# HOP Guard explains security keys

*Hi! I'm HOP Guard, the little purple guy who lives inside your HID-HOP. When you
sign in to a website with me, a lot happens in about one second. Here's what I
actually do, in plain words.*

---

## The problem with passwords

Passwords have three big weaknesses:

1. **They can be tricked out of you.** A fake website that looks exactly like your
   bank asks for your password, and you type it in. That's called *phishing*.
2. **They leak.** Websites get hacked and millions of passwords spill out.
3. **They get reused.** One leaked password can unlock ten of your accounts.

A security key fixes all three, because **there's nothing to type and nothing a
website can leak.**

## My secret stamp

When you sign up to a website with me, I make a brand-new **secret stamp** just for
that website. The stamp never leaves me. I give the website only a **picture of the
stamp** (that's the "public key").

Next time you sign in:

1. The website sends me a random message, different every time.
2. I stamp it.
3. The website compares my stamp mark with the picture it saved. It matches, so
   you're in.

A thief who steals the website's pictures can't do anything with them. **You can't
make a stamp from a picture of a stamp.** And because the message changes every
time, an old stamped message is useless too.

## Why fake websites can't fool me

Your browser always tells me the **real name** of the website asking, like
`wellsfargo.com`. A fake site called `wellsfarg0.com` (with a zero) gets a different
name, so I have no stamp for it and I just say "no." You don't have to spot the fake.
**I can't be fooled by a look-alike, because I don't look. I check the name.**

## Why you have to touch me

Before I stamp anything important, I wait for **you to press my button**. That
proves a real person is right there. A virus on your computer can't press a
physical button, so it can't secretly sign in as you while you're asleep.

While I wait, I keep telling your computer "still waiting for a touch" a few times
a second. If nobody presses within 30 seconds, I give up and nothing happens.

## How I talk to your computer: CTAP

Your computer and I speak a language called **CTAP** ("Client to Authenticator
Protocol"). The *client* is your browser or phone, and the *authenticator* is me.
Over USB we pass tiny 64-letter notes back and forth. The two most important
conversations are:

| Conversation | What it means |
|---|---|
| **MakeCredential** | "Make a new stamp for this website." (signing up) |
| **GetAssertion** | "Stamp this message for this website." (signing in) |
| **GetInfo** | "What can you do?" I list my abilities. |

## What CTAP 2.1 adds, and why it matters

CTAP 2.1 is the newer version of the language. It gives me extra abilities:

### 🔢 A PIN (something you *know*)
With a PIN, signing in needs **me plus a number only you know**. Even if someone
steals me, they can't use me.
- **The PIN is checked by me, not by the website.** It never travels across the
  internet.
- Before your computer sends me the PIN, we do a **secret handshake**
  (key agreement). That way the PIN is scrambled even on the USB cable.
- **Guessing doesn't work.** After 3 wrong tries in a row you have to unplug me,
  and after 8 wrong tries total I lock for good. No robot can guess its way in.

### 🗝️ Passkeys I remember (discoverable credentials)
Normally the website reminds me which stamp to use. With **discoverable
credentials**, *I* remember your account, so you don't even type a username: just
plug in, touch, enter your PIN, and you're in. These are what websites call
**passkeys**. I only have room for a limited number, so I keep the important ones.

### 📋 Credential management
You can ask me **"which accounts are stored on you?"** and delete the ones you don't
need. You stay in charge of what I keep.

### 🛡️ credProtect (keeping secrets quiet)
Some stamps can be marked **"don't even admit I have this without the PIN."** If I'm
stolen, the thief can't learn which websites you use.

### 🔐 hmac-secret (my secret maker)
Ask me the same question and I give back the **same secret answer** every time, but
**only I can make it**. Computers use this to **unlock encrypted disks**. For
example, Linux can unlock a whole hard drive with me.

### 💡 "Which key?" (selection)
If you have two keys plugged in, the computer asks us both to blink, and you touch
the one you want.

### 🧹 Reset
Wipes me completely, like new. To stop pranks, it only works **in the first few
seconds after plugging me in, and only with a touch.**

## Extra powers only HID-HOP has

- **📜 My diary (audit log).** I write down every sign-in: which website, which of my
  keys, and whether you approved it. Your phone shows you the list. While your
  phone has talked to me in the last five minutes, I tell it the moment a sign-in
  happens; otherwise it catches up the next time it syncs with me, like when you
  open the app. If you see a sign-in you don't remember, you'll know to look into
  it.
- **🔑 Key slots.** I can hold several separate identities, say "Work" and
  "Personal", and your phone shows which one is active.
- **📱 Phone nearby (optional).** You can tell me to work **only when your phone is
  close by**, or to ask your phone "OK to sign in to github.com?" before I stamp
  anything.

## What I *can't* protect you from (being honest)

- **Losing me without a backup.** Always register **two keys** for important
  accounts, me plus a spare, and keep the spare somewhere safe.
- **A virus that's already inside your computer while you're signed in.** I protect
  the *sign-in*. After that, your browser holds the session.
- **Sites that don't allow security keys.** Some sites only allow passkeys stored on
  your phone. For those, use your phone. For sites that only use codes or
  passwords, I can type them for you as a backup, but that's weaker than my stamp.

## Where I am right now

| Ability | Today | Coming |
|---|---|---|
| Secret stamps (MakeCredential / GetAssertion) | ✅ | |
| Touch to approve | ✅ | |
| Fake-website protection | ✅ | |
| PIN, passkeys I remember, credential management | | ✅ CTAP 2.1 |
| hmac-secret (disk unlock) | | ✅ CTAP 2.1 |
| Diary (audit log), key slots, phone nearby | | ✅ |
| **Secure vault chip** that even a lab can't read | | ✅ HID-HOP Stick A |

> **Grown-up note:** this test version keeps my secrets in normal chip memory, not a
> locked vault chip, and my "sign-in counter" always says 0. Use me as a **second**
> key next to one you trust, not as your only key, until the Stick A arrives.

*Stay safe. Touch me only when **you** are signing in!* 💜
