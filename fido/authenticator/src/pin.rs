// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! authenticatorClientPIN (CTAP 2.1 §6.5) and pinUvAuthToken state.

use crate::cbor::{self, put_cose, Enc, Seen};
use crate::crypto::{self, Shared};
use crate::*;
use minicbor::Decoder;

struct PinRequest<'a> {
    protocol: Option<u32>,
    sub: Option<u32>,
    key: Option<([u8; 32], [u8; 32])>,
    param: Option<&'a [u8]>,
    new_pin: Option<&'a [u8]>,
    pin_hash: Option<&'a [u8]>,
    permissions: Option<u32>,
    rp: Option<&'a str>,
}

/// The clientPIN subcommand of a request body, if it parses.
pub(crate) fn subcommand(body: &[u8]) -> Option<u32> {
    parse(body).ok()?.sub
}

fn parse(data: &[u8]) -> Result<PinRequest<'_>, u8> {
    let mut d = Decoder::new(data);
    let mut r = PinRequest {
        protocol: None,
        sub: None,
        key: None,
        param: None,
        new_pin: None,
        pin_hash: None,
        permissions: None,
        rp: None,
    };
    let mut seen = Seen::new();
    for _ in 0..cbor::map(&mut d)? {
        match seen.key(&mut d)? {
            1 => r.protocol = Some(cbor::uint(&mut d)?),
            2 => r.sub = Some(cbor::uint(&mut d)?),
            3 => r.key = Some(cbor::cose_key(&mut d)?),
            4 => r.param = Some(cbor::bytes(&mut d)?),
            5 => r.new_pin = Some(cbor::bytes(&mut d)?),
            6 => r.pin_hash = Some(cbor::bytes(&mut d)?),
            9 => r.permissions = Some(cbor::uint(&mut d)?),
            10 => r.rp = Some(cbor::text(&mut d)?),
            _ => cbor::skip(&mut d)?,
        }
    }
    cbor::end(&d, data)?;
    Ok(r)
}

/// Decrypts a padded new PIN, applies the PIN policy and returns LEFT(SHA-256(pin), 16).
fn new_pin_hash(shared: &Shared, enc: &[u8], min_len: u8) -> Result<[u8; 16], u8> {
    let body = enc
        .len()
        .checked_sub(shared.overhead())
        .ok_or(PIN_AUTH_INVALID)?;
    if !body.is_multiple_of(16) {
        return Err(PIN_AUTH_INVALID);
    }
    if body != 64 {
        return Err(INVALID_PARAMETER);
    }
    let mut padded = Zeroizing::new([0u8; 64]);
    shared
        .decrypt(enc, padded.as_mut())
        .ok_or(PIN_AUTH_INVALID)?;
    let len = padded.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    if len > 63 {
        return Err(PIN_POLICY_VIOLATION);
    }
    let pin = core::str::from_utf8(&padded[..len]).map_err(|_| PIN_POLICY_VIOLATION)?;
    if pin.chars().count() < min_len as usize {
        return Err(PIN_POLICY_VIOLATION);
    }
    let digest = Zeroizing::new(crypto::sha256(pin.as_bytes()));
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&digest[..16]);
    Ok(hash)
}

impl Authenticator {
    pub(crate) fn shared(&self, protocol: u8, key: &([u8; 32], [u8; 32])) -> Result<Shared, u8> {
        if !self.ready {
            return Err(INVALID_PARAMETER);
        }
        crypto::decapsulate(&self.agreement, &key.0, &key.1, protocol).ok_or(INVALID_PARAMETER)
    }

    /// encrypt() for the protocol; protocol 2 draws a fresh IV.
    pub(crate) fn seal<P: Platform>(
        p: &mut P,
        shared: &Shared,
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<usize, u8> {
        let mut iv = [0u8; 16];
        if shared.protocol == 2 && !p.random(&mut iv) {
            return Err(OTHER);
        }
        shared.encrypt(plain, &iv, out).ok_or(OTHER)
    }

    pub(crate) fn client_pin<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        body: &[u8],
        ev: Evidence,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let r = parse(body)?;
        let sub = r.sub.ok_or(MISSING_PARAMETER)?;
        self.load_pin(s)?;
        self.ensure_ready(p)?;
        match sub {
            0x01 => {
                w!(e.map(2).and_then(|e| {
                    e.u8(3)?
                        .u8(self.pin.retries)?
                        .u8(4)?
                        .bool(self.pin_fails >= 3)
                }))?;
                Ok(())
            }
            0x02 => {
                check_protocol(r.protocol)?;
                w!(e.map(1)?.u8(1))?;
                put_cose(e, &self.agreement_public, -25)
            }
            0x03 => self.set_pin(p, s, &r, ev),
            0x04 => self.change_pin(p, s, &r, ev),
            0x05 | 0x09 => self.pin_token(p, s, &r, sub == 0x09, e),
            0x06 => self.uv_token(p, &r, ev, e),
            0x07 => {
                w!(e.map(1)?.u8(5)?.u8(self.uv_retries))?;
                Ok(())
            }
            _ => Err(INVALID_SUBCOMMAND),
        }
    }

    /// Setting the PIN needs a press, and its record is written first: a
    /// program that could set a PIN without one could take a stick that has
    /// none.
    fn set_pin<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        r: &PinRequest<'_>,
        ev: Evidence,
    ) -> Result<(), u8> {
        let (Some(key), Some(new_pin), Some(param)) = (r.key, r.new_pin, r.param) else {
            return Err(MISSING_PARAMETER);
        };
        let protocol = check_protocol(r.protocol)?;
        if self.pin.set {
            return Err(PIN_AUTH_INVALID);
        }
        let shared = self.shared(protocol, &key)?;
        if !shared.verify(&[new_pin], param) {
            return Err(PIN_AUTH_INVALID);
        }
        let hash = new_pin_hash(&shared, new_pin, self.pin.min_len)?;
        if !ev.touched {
            return Err(NEED_TOUCH);
        }
        let seq = self.log_act(p, log::OP_PIN_SET, ev, false, 0, &[0; 32])?;
        self.pin.hash = hash;
        self.pin.retries = PIN_RETRIES;
        self.pin.set = true;
        if let Err(code) = self.save_pin(s) {
            self.pin = Pin::none();
            p.log_set_result(seq, code);
            return Err(code);
        }
        Ok(())
    }

    /// Changing the PIN needs a press too, and is recorded before the
    /// current PIN is checked.
    fn change_pin<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        r: &PinRequest<'_>,
        ev: Evidence,
    ) -> Result<(), u8> {
        let (Some(key), Some(new_pin), Some(pin_hash), Some(param)) =
            (r.key, r.new_pin, r.pin_hash, r.param)
        else {
            return Err(MISSING_PARAMETER);
        };
        let protocol = check_protocol(r.protocol)?;
        self.pin_usable()?;
        let shared = self.shared(protocol, &key)?;
        if !shared.verify(&[new_pin, pin_hash], param) {
            return Err(PIN_AUTH_INVALID);
        }
        if !ev.touched {
            return Err(NEED_TOUCH);
        }
        let seq = self.log_act(p, log::OP_PIN_CHANGE, ev, false, 0, &[0; 32])?;
        let result = (|| -> Result<(), u8> {
            self.verify_pin_hash(p, s, &shared, pin_hash)?;
            let hash = new_pin_hash(&shared, new_pin, self.pin.min_len)?;
            self.pin.hash = hash;
            self.save_pin(s)?;
            self.token.stop();
            if !p.random(&mut self.token.key) {
                return Err(OTHER);
            }
            Ok(())
        })();
        if let Err(code) = result {
            p.log_set_result(seq, code);
        }
        result
    }

    fn pin_usable(&self) -> Result<(), u8> {
        if !self.pin.set {
            Err(PIN_NOT_SET)
        } else if self.pin.retries == 0 {
            Err(PIN_BLOCKED)
        } else if self.pin_fails >= 3 {
            Err(PIN_AUTH_BLOCKED)
        } else {
            Ok(())
        }
    }

    /// Checks pinHashEnc against the stored PIN. The retry counter is
    /// decremented and persisted before the comparison.
    fn verify_pin_hash<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        shared: &Shared,
        pin_hash: &[u8],
    ) -> Result<(), u8> {
        self.pin.retries = self.pin.retries.saturating_sub(1);
        self.save_pin(s)?;
        let mut plain = Zeroizing::new([0u8; 32]);
        let matches = matches!(shared.decrypt(pin_hash, plain.as_mut()), Some(16))
            && crypto::same(&plain[..16], &self.pin.hash);
        if !matches {
            self.regenerate(p)?;
            self.pin_fails = self.pin_fails.saturating_add(1);
            return Err(if self.pin.retries == 0 {
                PIN_BLOCKED
            } else if self.pin_fails >= 3 {
                PIN_AUTH_BLOCKED
            } else {
                PIN_INVALID
            });
        }
        // The counter returns to the maximum in RAM. On flash it is written
        // back only when it is two or more below the maximum, and then to one
        // below (the resting value), so a right PIN usually costs no write:
        // the next decrement stores the value already there. A guesser gains
        // nothing: the stored value is never above the RAM one.
        self.pin_fails = 0;
        self.uv_retries = UV_RETRIES;
        let stored = self.pin.retries;
        self.pin.retries = PIN_RETRIES;
        if stored + 2 <= PIN_RETRIES {
            self.write_pin(s, PIN_RETRIES - 1)
        } else {
            Ok(())
        }
    }

    fn pin_token<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        r: &PinRequest<'_>,
        with_permissions: bool,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let (Some(key), Some(pin_hash)) = (r.key, r.pin_hash) else {
            return Err(MISSING_PARAMETER);
        };
        if with_permissions && r.permissions.is_none() {
            return Err(MISSING_PARAMETER);
        }
        let protocol = check_protocol(r.protocol)?;
        let permissions = if with_permissions {
            permissions(r.permissions)?
        } else if r.permissions.is_some() || r.rp.is_some() {
            return Err(INVALID_PARAMETER);
        } else {
            PERM_MC | PERM_GA
        };
        // A PIN token request is not an act: a program that has seen the PIN
        // can ask again. It goes to the burst, under its own back-off, before
        // the PIN counter is written.
        let rp = r.rp.map(|rp| crypto::sha256(rp.as_bytes()));
        self.log_request(p, log::KIND_PIN_REQUEST, rp.as_ref(), false, 0)?;
        self.pin_usable()?;
        let shared = self.shared(protocol, &key)?;
        if let Err(code) = self.verify_pin_hash(p, s, &shared, pin_hash) {
            let kind = if code == PIN_BLOCKED || code == PIN_AUTH_BLOCKED {
                log::KIND_PIN_BLOCKED
            } else {
                log::KIND_WRONG_PIN
            };
            // What the attempt led to is on flash before the answer.
            return Err(if p.log_outcome(kind, code) {
                code
            } else {
                OTHER
            });
        }
        if !p.log_outcome(log::KIND_PIN_TOKEN, OK) {
            return Err(OTHER);
        }
        self.issue_token(p, permissions, r.rp)?;
        self.send_token(p, &shared, e)
    }

    fn uv_token<P: Platform>(
        &mut self,
        p: &mut P,
        r: &PinRequest<'_>,
        ev: Evidence,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let (Some(key), Some(_)) = (r.key, r.permissions) else {
            return Err(MISSING_PARAMETER);
        };
        let protocol = check_protocol(r.protocol)?;
        let permissions = permissions(r.permissions)?;
        if !p.uv_available() {
            return Err(NOT_ALLOWED);
        }
        if self.uv_blocked() {
            return Err(UV_BLOCKED);
        }
        let shared = self.shared(protocol, &key)?;
        match ev.uv {
            None => {
                self.set_prompt(r.rp.unwrap_or(""));
                Err(NEED_UV)
            }
            Some(false) => {
                self.uv_retries = self.uv_retries.saturating_sub(1);
                Err(if self.uv_retries == 0 {
                    UV_BLOCKED
                } else {
                    UV_INVALID
                })
            }
            Some(true) => {
                // A token granted by an approval on the phone is an act:
                // recorded, with the site of the prompt, before it exists.
                self.uv_retries = UV_RETRIES;
                let rp =
                    r.rp.map(|rp| crypto::sha256(rp.as_bytes()))
                        .unwrap_or([0; 32]);
                self.log_act(p, log::OP_PHONE_TOKEN, ev, false, 0, &rp)?;
                self.issue_token(p, permissions, r.rp)?;
                self.token.via_phone = true;
                self.send_token(p, &shared, e)
            }
        }
    }

    fn issue_token<P: Platform>(
        &mut self,
        p: &mut P,
        permissions: u8,
        rp: Option<&str>,
    ) -> Result<(), u8> {
        self.token.stop();
        if !p.random(&mut self.token.key) {
            return Err(OTHER);
        }
        self.token.in_use = true;
        self.token.uv = true;
        self.token.permissions = permissions;
        self.token.rp = rp.map(|rp| crypto::sha256(rp.as_bytes()));
        self.token.started = p.now_ms();
        Ok(())
    }

    fn send_token<P: Platform>(
        &self,
        p: &mut P,
        shared: &Shared,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let mut sealed = Zeroizing::new([0u8; 48]);
        let len = Self::seal(p, shared, &self.token.key, sealed.as_mut())?;
        w!(e.map(1)?.u8(2)?.bytes(&sealed[..len]))?;
        Ok(())
    }

    pub(crate) fn uv_blocked(&self) -> bool {
        self.uv_retries == 0 || (self.pin.set && self.pin.retries == 0)
    }

    /// Built-in user verification for MakeCredential/GetAssertion "uv": true.
    /// Ok(true) verified, Ok(false) the request must wait for the result.
    pub(crate) fn builtin_uv(&mut self, ev: Evidence) -> Result<bool, u8> {
        if self.uv_blocked() {
            return Err(self.uv_failure());
        }
        match ev.uv {
            None => Ok(false),
            Some(true) => {
                self.uv_retries = UV_RETRIES;
                Ok(true)
            }
            Some(false) => {
                self.uv_retries = self.uv_retries.saturating_sub(1);
                Err(self.uv_failure())
            }
        }
    }

    fn uv_failure(&self) -> u8 {
        if self.pin.set {
            PUAT_REQUIRED
        } else if self.uv_retries == 0 {
            PIN_BLOCKED
        } else {
            OPERATION_DENIED
        }
    }

    /// verify(pinUvAuthToken, message, tag), including the in-use and usage timers.
    pub(crate) fn check_token<P: Platform>(
        &mut self,
        p: &P,
        protocol: u8,
        parts: &[&[u8]],
        tag: &[u8],
    ) -> Result<(), u8> {
        if !self.token.in_use {
            return Err(PIN_AUTH_INVALID);
        }
        let age = p.now_ms().wrapping_sub(self.token.started);
        if age > TOKEN_MAX_MS || (!self.token.used && age > TOKEN_INITIAL_MS) {
            self.token.stop();
            return Err(PIN_AUTH_INVALID);
        }
        if !crypto::verify_mac(protocol, &self.token.key, parts, tag) {
            return Err(PIN_AUTH_INVALID);
        }
        self.token.used = true;
        Ok(())
    }

    /// pinUvAuthParam checks for MakeCredential (mc) and GetAssertion (ga).
    pub(crate) fn authorize<P: Platform>(
        &mut self,
        p: &P,
        protocol: u8,
        client_hash: &[u8],
        tag: &[u8],
        permission: u8,
        rp_hash: &[u8; 32],
    ) -> Result<(), u8> {
        self.check_token(p, protocol, &[client_hash], tag)?;
        if !self.token.uv || self.token.permissions & permission == 0 {
            return Err(PIN_AUTH_INVALID);
        }
        // A token issued without an RP is bound to the first RP it is used
        // for, here, whatever later happens to the request and whether or
        // not it collects user presence (CTAP 2.1, authenticatorMakeCredential
        // step 11.1.7.1, authenticatorGetAssertion step 6.1.6.1). Binding
        // only once presence was collected would leave a token used for
        // silent sign-ins valid for every RP for its whole lifetime.
        match self.token.rp {
            Some(bound) if bound != *rp_hash => Err(PIN_AUTH_INVALID),
            Some(_) => Ok(()),
            None => {
                self.token.rp = Some(*rp_hash);
                Ok(())
            }
        }
    }

    /// After a token-authorized operation that collected user presence: clear
    /// the verified flag and all permissions. The RP is normally bound
    /// already (`authorize`); binding here as well keeps a caller that skipped
    /// `authorize` from leaving the token unbound.
    pub(crate) fn consume_token(&mut self, rp_hash: &[u8; 32]) {
        if self.token.in_use {
            if self.token.rp.is_none() {
                self.token.rp = Some(*rp_hash);
            }
            self.token.uv = false;
            self.token.permissions = 0;
        }
    }
}

fn permissions(value: Option<u32>) -> Result<u8, u8> {
    let value = value.ok_or(MISSING_PARAMETER)?;
    if value == 0 {
        return Err(INVALID_PARAMETER);
    }
    let known = (value & KNOWN_PERMISSIONS as u32) as u8;
    if known & UNSUPPORTED_PERMISSIONS != 0 {
        return Err(UNAUTHORIZED_PERMISSION);
    }
    Ok(known)
}
