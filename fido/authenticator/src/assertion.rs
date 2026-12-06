// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! authenticatorMakeCredential, authenticatorGetAssertion and
//! authenticatorGetNextAssertion (CTAP 2.1 §6.1-6.3).

use crate::cbor::{self, put_cose, put_descriptor, Enc, Seen};
use crate::crypto::{self, Shared};
use crate::store::{Record, USER_ID_MAX};
use crate::*;
use minicbor::Decoder;
use p256::ecdsa::{signature::Signer, Signature};

struct Make<'a> {
    hash: &'a [u8],
    rp: &'a str,
    user_id: &'a [u8],
    name: &'a str,
    display: &'a str,
    params: bool,
    es256: bool,
    exclude: &'a [u8],
    rk: bool,
    up: Option<bool>,
    uv: bool,
    protect: u8,
    hmac: bool,
    param: Option<&'a [u8]>,
    protocol: Option<u32>,
    enterprise: bool,
}

struct HmacIn<'a> {
    key: ([u8; 32], [u8; 32]),
    salt_enc: &'a [u8],
    salt_auth: &'a [u8],
    protocol: Option<u32>,
}

struct Get<'a> {
    rp: &'a str,
    hash: &'a [u8],
    allow: &'a [u8],
    up: bool,
    uv: bool,
    rk: bool,
    hmac: Option<HmacIn<'a>>,
    param: Option<&'a [u8]>,
    protocol: Option<u32>,
}

/// Options map: rk, up, uv. Unknown options are ignored.
fn options(d: &mut Decoder<'_>) -> Result<[Option<bool>; 3], u8> {
    let mut out = [None; 3];
    for _ in 0..cbor::map(d)? {
        let slot = match cbor::text(d)? {
            "rk" => 0,
            "up" => 1,
            "uv" => 2,
            _ => {
                cbor::skip(d)?;
                continue;
            }
        };
        out[slot] = Some(cbor::boolean(d)?);
    }
    Ok(out)
}

fn parse_make(data: &[u8]) -> Result<Make<'_>, u8> {
    let mut d = Decoder::new(data);
    let mut r = Make {
        hash: &[],
        rp: "",
        user_id: &[],
        name: "",
        display: "",
        params: false,
        es256: false,
        exclude: &[],
        rk: false,
        up: None,
        uv: false,
        protect: 0,
        hmac: false,
        param: None,
        protocol: None,
        enterprise: false,
    };
    let mut seen = Seen::new();
    for _ in 0..cbor::map(&mut d)? {
        match seen.key(&mut d)? {
            1 => r.hash = cbor::bytes(&mut d)?,
            2 => {
                for _ in 0..cbor::map(&mut d)? {
                    if cbor::text(&mut d)? == "id" {
                        r.rp = cbor::text(&mut d)?;
                    } else {
                        cbor::skip(&mut d)?;
                    }
                }
            }
            3 => {
                for _ in 0..cbor::map(&mut d)? {
                    match cbor::text(&mut d)? {
                        "id" => r.user_id = cbor::bytes(&mut d)?,
                        "name" => r.name = cbor::text(&mut d)?,
                        "displayName" => r.display = cbor::text(&mut d)?,
                        _ => cbor::skip(&mut d)?,
                    }
                }
                if r.user_id.is_empty() || r.user_id.len() > USER_ID_MAX {
                    return Err(INVALID_PARAMETER);
                }
            }
            4 => {
                r.params = true;
                for _ in 0..cbor::array(&mut d)? {
                    let mut alg = None;
                    let mut typ = None;
                    for _ in 0..cbor::map(&mut d)? {
                        match cbor::text(&mut d)? {
                            "alg" => alg = Some(cbor::int(&mut d)?),
                            "type" => typ = Some(cbor::text(&mut d)?),
                            _ => cbor::skip(&mut d)?,
                        }
                    }
                    let (Some(alg), Some(typ)) = (alg, typ) else {
                        return Err(INVALID_CBOR);
                    };
                    r.es256 |= alg == -7 && typ == "public-key";
                }
            }
            5 => {
                r.exclude = cbor::raw(data, &mut d)?;
                descriptors(r.exclude, |_| Ok(false))?;
            }
            6 => {
                for _ in 0..cbor::map(&mut d)? {
                    match cbor::text(&mut d)? {
                        "credProtect" => {
                            let level = cbor::uint(&mut d)?;
                            if (1..=3).contains(&level) {
                                r.protect = level as u8;
                            }
                        }
                        "hmac-secret" => r.hmac = cbor::boolean(&mut d)?,
                        _ => cbor::skip(&mut d)?,
                    }
                }
            }
            7 => {
                let [rk, up, uv] = options(&mut d)?;
                r.rk = rk.unwrap_or(false);
                r.up = up;
                r.uv = uv.unwrap_or(false);
            }
            8 => r.param = Some(cbor::bytes(&mut d)?),
            9 => r.protocol = Some(cbor::uint(&mut d)?),
            10 => {
                cbor::skip(&mut d)?;
                r.enterprise = true;
            }
            _ => cbor::skip(&mut d)?,
        }
    }
    cbor::end(&d, data)?;
    if r.rp.is_empty() || r.hash.is_empty() || r.user_id.is_empty() || !r.params {
        return Err(MISSING_PARAMETER);
    }
    if r.rp.len() > 253 || r.hash.len() != 32 {
        return Err(INVALID_PARAMETER);
    }
    Ok(r)
}

fn parse_get(data: &[u8]) -> Result<Get<'_>, u8> {
    let mut d = Decoder::new(data);
    let mut r = Get {
        rp: "",
        hash: &[],
        allow: &[],
        up: true,
        uv: false,
        rk: false,
        hmac: None,
        param: None,
        protocol: None,
    };
    let mut seen = Seen::new();
    for _ in 0..cbor::map(&mut d)? {
        match seen.key(&mut d)? {
            1 => r.rp = cbor::text(&mut d)?,
            2 => r.hash = cbor::bytes(&mut d)?,
            3 => {
                r.allow = cbor::raw(data, &mut d)?;
                descriptors(r.allow, |_| Ok(false))?;
                if cbor::array(&mut Decoder::new(r.allow))? == 0 {
                    r.allow = &[]; // An empty allowList means discovery.
                }
            }
            4 => {
                for _ in 0..cbor::map(&mut d)? {
                    if cbor::text(&mut d)? != "hmac-secret" {
                        cbor::skip(&mut d)?;
                        continue;
                    }
                    let (mut key, mut enc, mut auth, mut protocol) = (None, None, None, None);
                    for _ in 0..cbor::map(&mut d)? {
                        match cbor::uint(&mut d)? {
                            1 => key = Some(cbor::cose_key(&mut d)?),
                            2 => enc = Some(cbor::bytes(&mut d)?),
                            3 => auth = Some(cbor::bytes(&mut d)?),
                            4 => protocol = Some(cbor::uint(&mut d)?),
                            _ => cbor::skip(&mut d)?,
                        }
                    }
                    let (Some(key), Some(salt_enc), Some(salt_auth)) = (key, enc, auth) else {
                        return Err(MISSING_PARAMETER);
                    };
                    r.hmac = Some(HmacIn {
                        key,
                        salt_enc,
                        salt_auth,
                        protocol,
                    });
                }
            }
            5 => {
                let [rk, up, uv] = options(&mut d)?;
                r.rk = rk.is_some();
                r.up = up.unwrap_or(true);
                r.uv = uv.unwrap_or(false);
            }
            6 => r.param = Some(cbor::bytes(&mut d)?),
            7 => r.protocol = Some(cbor::uint(&mut d)?),
            _ => cbor::skip(&mut d)?,
        }
    }
    cbor::end(&d, data)?;
    if r.rp.is_empty() || r.hash.is_empty() {
        return Err(MISSING_PARAMETER);
    }
    if r.rp.len() > 253 || r.hash.len() != 32 {
        return Err(INVALID_PARAMETER);
    }
    Ok(r)
}

/// Calls `f` with each "public-key" credential ID in a descriptor list until
/// it returns true; returns whether it did. Validates the whole list.
fn descriptors<'a>(
    list: &'a [u8],
    mut f: impl FnMut(&'a [u8]) -> Result<bool, u8>,
) -> Result<bool, u8> {
    if list.is_empty() {
        return Ok(false);
    }
    let mut d = Decoder::new(list);
    let mut found = false;
    for _ in 0..cbor::array(&mut d)? {
        let mut id = None;
        let mut typ = None;
        for _ in 0..cbor::map(&mut d)? {
            match cbor::text(&mut d)? {
                "id" => id = Some(cbor::bytes(&mut d)?),
                "type" => typ = Some(cbor::text(&mut d)?),
                _ => cbor::skip(&mut d)?,
            }
        }
        let (Some(id), Some(typ)) = (id, typ) else {
            return Err(INVALID_CBOR);
        };
        if !found && typ == "public-key" {
            found = f(id)?;
        }
    }
    cbor::end(&d, list)?;
    Ok(found)
}

/// Responds to the zero-length pinUvAuthParam probe after a touch.
fn probe(pin_set: bool, ev: Evidence) -> Result<(), u8> {
    if !ev.touched {
        Err(NEED_TOUCH)
    } else if pin_set {
        Err(PIN_INVALID)
    } else {
        Err(PIN_NOT_SET)
    }
}

/// The park status for missing evidence.
fn park(uv_pending: bool, touch_pending: bool) -> u8 {
    match (uv_pending, touch_pending) {
        (true, true) => NEED_UV_AND_TOUCH,
        (true, false) => NEED_UV,
        _ => NEED_TOUCH,
    }
}

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

impl Authenticator {
    pub(crate) fn make_credential<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        body: &[u8],
        ev: Evidence,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        self.audit_rp = [0; 32];
        let r = parse_make(body)?;
        self.audit_rp = crypto::sha256(r.rp.as_bytes());
        self.load_pin(s)?;
        self.load_index(s)?;
        let mut protocol = 0;
        if let Some(param) = r.param {
            if param.is_empty() {
                return probe(self.pin.set, ev);
            }
            protocol = check_protocol(r.protocol)?;
        }
        if !r.es256 {
            return Err(UNSUPPORTED_ALGORITHM);
        }
        let uv_option = r.uv && r.param.is_none();
        if uv_option && !p.uv_available() {
            return Err(INVALID_OPTION);
        }
        if r.up == Some(false) {
            return Err(INVALID_OPTION);
        }
        if r.enterprise {
            return Err(INVALID_PARAMETER);
        }
        let root = Zeroizing::new(*self.root()?);
        let rp_hash = self.audit_rp;
        let protected = self.pin.set || p.uv_available();
        let mut uv = false;
        if let Some(param) = r.param {
            self.authorize(p, protocol, r.hash, param, PERM_MC, &rp_hash)?;
            uv = true;
        } else if uv_option {
            if !self.builtin_uv(ev)? {
                self.set_prompt(r.rp);
                return Err(park(true, !ev.touched));
            }
            uv = true;
        } else if protected && r.rk {
            // A discoverable credential on a protected device needs verification.
            return Err(if self.pin.set {
                PUAT_REQUIRED
            } else {
                OPERATION_DENIED
            });
        }
        if self.excluded(s, &root, r.exclude, &rp_hash, uv)? {
            return Err(if ev.touched {
                CREDENTIAL_EXCLUDED
            } else {
                NEED_TOUCH
            });
        }
        if !ev.touched {
            return Err(NEED_TOUCH);
        }
        // The record, then the passkey, then the reply: nothing is stored or
        // signed for a registration the log could not record.
        let token = r.param.is_some();
        let signed = log::SIGNED_UP | if uv { log::SIGNED_UV } else { 0 };
        let seq = self.log_act(p, log::OP_REGISTER, ev, token, signed, &rp_hash)?;
        if token {
            self.consume_token(&rp_hash);
        }
        let result = self.register(p, s, &r, &root, &rp_hash, uv, e);
        if let Err(code) = result {
            p.log_set_result(seq, code);
        }
        result
    }

    /// The rest of a registration, once its record is on flash.
    #[allow(clippy::too_many_arguments)]
    fn register<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        r: &Make<'_>,
        root: &[u8; 32],
        rp_hash: &[u8; 32],
        uv: bool,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let protect = r.protect.max(1);
        let flags = protect | if r.rk { FLAG_RK } else { 0 };
        let mut nonce = Zeroizing::new([0u8; 32]);
        if !p.random(nonce.as_mut()) {
            return Err(OTHER);
        }
        let id = make_handle(root, flags, rp_hash, &nonce);
        if r.rk {
            self.store_resident(s, r, protect, &id, rp_hash)?;
        }
        let key = credential_key(root, rp_hash, &id[2..34])?;

        let mut auth = [0u8; 256];
        auth[..32].copy_from_slice(rp_hash);
        let extensions = r.protect != 0 || r.hmac;
        auth[32] = UP | AT | if uv { UV } else { 0 } | if extensions { ED } else { 0 };
        // signCount stays zero: this authenticator keeps no counter.
        auth[37..53].copy_from_slice(&p.aaguid());
        auth[53..55].copy_from_slice(&(HANDLE_LEN as u16).to_be_bytes());
        auth[55..55 + HANDLE_LEN].copy_from_slice(&id);
        let start = 55 + HANDLE_LEN;
        let mut tail = Encoder::new(Cursor::new(&mut auth[start..]));
        put_cose(&mut tail, &public_of(&key), -7)?;
        if extensions {
            w!(tail.map(u64::from(r.protect != 0) + u64::from(r.hmac)))?;
            if r.protect != 0 {
                w!(tail.str("credProtect")?.u8(protect))?;
            }
            if r.hmac {
                w!(tail.str("hmac-secret")?.bool(true))?;
            }
        }
        let len = start + tail.writer().position();
        w!(e.map(3)
            .and_then(|e| e.u8(1)?.str("none")?.u8(2)?.bytes(&auth[..len]))
            .and_then(|e| e.u8(3)?.map(0)))?;
        Ok(())
    }

    /// True if the exclude list names a credential of ours for this RP that
    /// the current verification state may reveal.
    fn excluded<S: Store>(
        &self,
        s: &mut S,
        root: &[u8; 32],
        list: &[u8],
        rp_hash: &[u8; 32],
        uv: bool,
    ) -> Result<bool, u8> {
        descriptors(list, |id| {
            let Some(flags) = handle_flags(root, rp_hash, id) else {
                return Ok(false);
            };
            if flags & FLAG_RK != 0 && self.find_record(s, id)?.is_none() {
                return Ok(false);
            }
            Ok(flags & 3 != 3 || uv)
        })
    }

    fn store_resident<S: Store>(
        &mut self,
        s: &mut S,
        r: &Make<'_>,
        protect: u8,
        id: &[u8; HANDLE_LEN],
        rp_hash: &[u8; 32],
    ) -> Result<(), u8> {
        // A passkey for the same site and user is replaced only within the
        // active key slot: `live_record` yields a record only if its slot
        // field names the active slot and its handle verifies under that
        // slot's root. Another slot's passkey for the same account is a
        // separate passkey and is never touched.
        let mut target = None;
        for i in 0..CAPACITY {
            if self.index[i].used && self.index[i].rp == *rp_hash {
                if let Some(old) = self.live_record(s, i)? {
                    if old.user_id() == r.user_id {
                        target = Some(i);
                        break;
                    }
                }
            }
        }
        let i = match target.or_else(|| self.index.iter().position(|slot| !slot.used)) {
            Some(i) => i,
            None => return Err(KEY_STORE_FULL),
        };
        let seq = self.index.iter().map(|slot| slot.seq).max().unwrap_or(0) + 1;
        let record = Record::new(
            self.active,
            protect,
            seq,
            id,
            rp_hash,
            r.rp,
            r.user_id,
            r.name,
            r.display,
        );
        s.write(RECORD_KEY + i as u16, &record.bytes)
            .map_err(|_| OTHER)?;
        self.index[i] = Slot {
            used: true,
            seq,
            rp: *rp_hash,
        };
        Ok(())
    }

    pub(crate) fn get_assertion<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        body: &[u8],
        ev: Evidence,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        self.audit_rp = [0; 32];
        let r = parse_get(body)?;
        self.audit_rp = crypto::sha256(r.rp.as_bytes());
        self.load_pin(s)?;
        self.load_index(s)?;
        let mut protocol = 0;
        if let Some(param) = r.param {
            if param.is_empty() {
                return probe(self.pin.set, ev);
            }
            protocol = check_protocol(r.protocol)?;
        }
        let uv_option = r.uv && r.param.is_none();
        if uv_option && !p.uv_available() {
            return Err(INVALID_OPTION);
        }
        if r.rk {
            return Err(UNSUPPORTED_OPTION);
        }
        if r.hmac.is_some() && !r.up {
            return Err(UNSUPPORTED_OPTION);
        }
        let rp_hash = self.audit_rp;
        let mut uv = false;
        if let Some(param) = r.param {
            self.authorize(p, protocol, r.hash, param, PERM_GA, &rp_hash)?;
            uv = true;
        } else if uv_option {
            if !self.builtin_uv(ev)? {
                self.set_prompt(r.rp);
                return Err(park(true, r.up && !ev.touched));
            }
            uv = true;
        }
        let root = Zeroizing::new(*self.root()?);

        // Applicable credentials, most recent first when discovered.
        let mut list = [0u8; CAPACITY];
        let mut seqs = [0u32; CAPACITY];
        let mut count = 0usize;
        let mut chosen: Option<[u8; HANDLE_LEN]> = None;
        let mut chosen_record = None;
        if !r.allow.is_empty() {
            descriptors(r.allow, |id| {
                let Some(flags) = handle_flags(&root, &rp_hash, id) else {
                    return Ok(false);
                };
                if flags & 3 == 3 && !uv {
                    return Ok(false);
                }
                if flags & FLAG_RK != 0 {
                    match self.find_record(s, id)? {
                        Some((_, record)) => chosen_record = Some(record),
                        None => return Ok(false),
                    }
                }
                chosen = Some(id.try_into().unwrap());
                Ok(true)
            })?;
            if chosen.is_none() {
                return Err(NO_CREDENTIALS);
            }
        } else {
            for i in 0..CAPACITY {
                if !self.index[i].used || self.index[i].rp != rp_hash {
                    continue;
                }
                let Some(record) = self.live_record(s, i)? else {
                    continue;
                };
                if record.protect() >= 2 && !uv {
                    continue;
                }
                // Insertion sort by descending creation sequence.
                let seq = record.seq();
                let mut at = count;
                while at > 0 && seqs[at - 1] < seq {
                    list[at] = list[at - 1];
                    seqs[at] = seqs[at - 1];
                    at -= 1;
                }
                list[at] = i as u8;
                seqs[at] = seq;
                count += 1;
            }
            if count == 0 {
                return Err(NO_CREDENTIALS);
            }
        }

        let hmac = match &r.hmac {
            Some(h) => Some(self.prepare_hmac(h)?),
            None => None,
        };
        if r.up && !ev.touched {
            return Err(NEED_TOUCH);
        }
        let up = r.up;
        let token = r.param.is_some();
        // The record of an act (a press, or an approval on the phone in this
        // request), or the burst for a signature without one, is on flash
        // before the signature and before any state changes.
        let signed = if up { log::SIGNED_UP } else { 0 } | if uv { log::SIGNED_UV } else { 0 };
        let seq = if up || ev.uv.is_some() {
            Some(self.log_act(p, log::OP_SIGN_IN, ev, token, signed, &rp_hash)?)
        } else {
            let kind = if token {
                log::KIND_SILENT_TOKEN
            } else {
                log::KIND_SILENT
            };
            self.log_request(p, kind, Some(&rp_hash), token, signed)?;
            None
        };
        if token && up {
            self.consume_token(&rp_hash);
        }
        let result = (|| -> Result<(), u8> {
            let salts = hmac
                .as_ref()
                .map(|(shared, salts, len)| (shared, &salts[..*len]));
            if let Some(id) = chosen {
                self.sign_assertion(
                    p,
                    &id,
                    chosen_record.as_ref(),
                    &rp_hash,
                    r.hash,
                    up,
                    uv,
                    salts,
                    None,
                    e,
                )?;
                self.remember_presence(p, up, r.hash, &rp_hash);
                return Ok(());
            }
            let record = read_record(s, list[0] as usize)?.ok_or(OTHER)?;
            let number = if count > 1 { Some(count as u8) } else { None };
            self.sign_assertion(
                p,
                record.id(),
                Some(&record),
                &rp_hash,
                r.hash,
                up,
                uv,
                salts,
                number,
                e,
            )?;
            self.remember_presence(p, up, r.hash, &rp_hash);
            if count > 1 {
                self.next.clear();
                self.next.count = count as u8;
                self.next.pos = 1;
                self.next.list = list;
                self.next.client_hash.copy_from_slice(r.hash);
                self.next.rp_hash = rp_hash;
                self.next.up = up;
                self.next.uv = uv;
                self.next.started = p.now_ms();
                self.next.seq = seq;
                self.next.token = token;
                if let Some((shared, salts, len)) = &hmac {
                    self.next.hmac.copy_from(shared);
                    self.next.salts = **salts;
                    self.next.salt_len = *len as u8;
                }
            }
            Ok(())
        })();
        if let (Err(code), Some(seq)) = (result, seq) {
            p.log_set_result(seq, code);
        }
        result
    }

    fn prepare_hmac(&self, h: &HmacIn<'_>) -> Result<(Shared, Zeroizing<[u8; 64]>, usize), u8> {
        let protocol = match h.protocol {
            None | Some(1) => 1,
            Some(2) => 2,
            Some(_) => return Err(INVALID_PARAMETER),
        };
        let shared = self.shared(protocol, &h.key)?;
        if !shared.verify(&[h.salt_enc], h.salt_auth) {
            return Err(PIN_AUTH_INVALID);
        }
        let mut salts = Zeroizing::new([0u8; 64]);
        match shared.decrypt(h.salt_enc, salts.as_mut()) {
            Some(len @ (32 | 64)) => Ok((shared, salts, len)),
            _ => Err(INVALID_PARAMETER),
        }
    }

    pub(crate) fn next_assertion<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let now = p.now_ms();
        if self.next.count == 0
            || self.next.pos >= self.next.count
            || now.wrapping_sub(self.next.started) > NEXT_ASSERTION_MS
        {
            self.next.clear();
            return Err(NOT_ALLOWED);
        }
        let i = self.next.list[self.next.pos as usize] as usize;
        let Some(record) = self.live_record(s, i)? else {
            self.next.clear();
            return Err(NO_CREDENTIALS);
        };
        let rp = self.next.rp_hash;
        // Counted on the sign-in's record when it was an act; otherwise a
        // silent signature like any other, on flash with its site first.
        let signed = if self.next.up { log::SIGNED_UP } else { 0 }
            | if self.next.uv { log::SIGNED_UV } else { 0 };
        match self.next.seq {
            Some(seq) => {
                if !p.log_more(seq) {
                    self.next.clear();
                    return Err(OTHER);
                }
            }
            None => {
                let token = self.next.token;
                if let Err(code) = self.log_request(p, log::KIND_MORE, Some(&rp), token, signed) {
                    if code != NEED_WAIT {
                        self.next.clear();
                    }
                    return Err(code);
                }
            }
        }
        let salt_len = self.next.salt_len as usize;
        let hmac = if salt_len > 0 {
            Some((&self.next.hmac, &self.next.salts[..salt_len]))
        } else {
            None
        };
        let rp_hash = self.next.rp_hash;
        let client_hash = self.next.client_hash;
        self.sign_assertion(
            p,
            record.id(),
            Some(&record),
            &rp_hash,
            &client_hash,
            self.next.up,
            self.next.uv,
            hmac,
            None,
            e,
        )?;
        self.next.pos += 1;
        self.next.started = now;
        Ok(())
    }

    /// After an assertion signed with user presence, remember what was signed
    /// and for which RP: a continuous-signing session may be opened from
    /// exactly this assertion (session.rs). Only called once signing succeeded.
    fn remember_presence<P: Platform>(
        &mut self,
        p: &P,
        up: bool,
        client_hash: &[u8],
        rp_hash: &[u8; 32],
    ) {
        if !up || client_hash.len() != 32 {
            return;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(client_hash);
        self.last_up = crate::session::LastUp {
            client_hash: hash,
            rp_hash: *rp_hash,
            at_ms: p.now_ms(),
            valid: true,
        };
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_assertion<P: Platform>(
        &self,
        p: &mut P,
        id: &[u8; HANDLE_LEN],
        record: Option<&Record>,
        rp_hash: &[u8; 32],
        client_hash: &[u8],
        up: bool,
        uv: bool,
        hmac: Option<(&Shared, &[u8])>,
        number: Option<u8>,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let root = self.root()?;
        let key = credential_key(root, rp_hash, &id[2..34])?;
        // authData plus room for the hmac-secret output, then clientDataHash.
        let mut signed = [0u8; 37 + 96 + 32];
        signed[..32].copy_from_slice(rp_hash);
        signed[32] = if up { UP } else { 0 } | if uv { UV } else { 0 };
        let mut len = 37;
        if let Some((shared, salts)) = hmac {
            let secret = cred_random(root, rp_hash, id, uv);
            let mut outputs = Zeroizing::new([0u8; 64]);
            outputs[..32].copy_from_slice(&crypto::mac(secret.as_ref(), &[&salts[..32]]));
            if salts.len() == 64 {
                outputs[32..].copy_from_slice(&crypto::mac(secret.as_ref(), &[&salts[32..]]));
            }
            let mut sealed = [0u8; 80];
            let n = Self::seal(p, shared, &outputs[..salts.len()], &mut sealed)?;
            signed[32] |= ED;
            let mut ext = Encoder::new(Cursor::new(&mut signed[37..37 + 96]));
            w!(ext.map(1)?.str("hmac-secret")?.bytes(&sealed[..n]))?;
            len += ext.writer().position();
        }
        signed[len..len + 32].copy_from_slice(client_hash);
        let signature: Signature = key.sign(&signed[..len + 32]);
        let der = signature.to_der();

        let entries = 3 + u64::from(record.is_some()) + u64::from(number.is_some());
        w!(e.map(entries)?.u8(1))?;
        put_descriptor(e, id)?;
        w!(e.u8(2)?.bytes(&signed[..len])?.u8(3)?.bytes(der.as_bytes()))?;
        if let Some(record) = record {
            // Names are personal data: only after user verification.
            let name = uv && !record.name().is_empty();
            let display = uv && !record.display().is_empty();
            w!(e.u8(4)?.map(1 + u64::from(name) + u64::from(display)))?;
            w!(e.str("id")?.bytes(record.user_id()))?;
            if name {
                w!(e.str("name")?.str(record.name()))?;
            }
            if display {
                w!(e.str("displayName")?.str(record.display()))?;
            }
        }
        if let Some(number) = number {
            w!(e.u8(5)?.u8(number))?;
        }
        Ok(())
    }
}
