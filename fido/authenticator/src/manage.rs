// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

//! authenticatorCredentialManagement (CTAP 2.1 §6.8) and authenticatorReset (§6.6).

use crate::cbor::{self, put_cose, put_descriptor, Enc, Seen};
use crate::slots::{Table, FLAG_RESET_INCOMPLETE};
use crate::store::Record;
use crate::*;
use minicbor::Decoder;

struct Request<'a> {
    sub: Option<u32>,
    params: &'a [u8],
    protocol: Option<u32>,
    param: Option<&'a [u8]>,
}

#[derive(Default)]
struct Params<'a> {
    rp_hash: Option<&'a [u8]>,
    id: Option<&'a [u8]>,
    user_id: Option<&'a [u8]>,
    name: &'a str,
    display: &'a str,
    user: bool,
}

fn parse(data: &[u8]) -> Result<Request<'_>, u8> {
    let mut d = Decoder::new(data);
    let mut r = Request {
        sub: None,
        params: &[],
        protocol: None,
        param: None,
    };
    let mut seen = Seen::new();
    for _ in 0..cbor::map(&mut d)? {
        match seen.key(&mut d)? {
            1 => r.sub = Some(cbor::uint(&mut d)?),
            2 => r.params = cbor::raw(data, &mut d)?,
            3 => r.protocol = Some(cbor::uint(&mut d)?),
            4 => r.param = Some(cbor::bytes(&mut d)?),
            _ => cbor::skip(&mut d)?,
        }
    }
    cbor::end(&d, data)?;
    Ok(r)
}

fn parse_params(data: &[u8]) -> Result<Params<'_>, u8> {
    let mut p = Params::default();
    if data.is_empty() {
        return Ok(p);
    }
    let mut d = Decoder::new(data);
    let mut seen = Seen::new();
    for _ in 0..cbor::map(&mut d)? {
        match seen.key(&mut d)? {
            1 => p.rp_hash = Some(cbor::bytes(&mut d)?),
            2 => {
                for _ in 0..cbor::map(&mut d)? {
                    if cbor::text(&mut d)? == "id" {
                        p.id = Some(cbor::bytes(&mut d)?);
                    } else {
                        cbor::skip(&mut d)?;
                    }
                }
            }
            3 => {
                p.user = true;
                for _ in 0..cbor::map(&mut d)? {
                    match cbor::text(&mut d)? {
                        "id" => p.user_id = Some(cbor::bytes(&mut d)?),
                        "name" => p.name = cbor::text(&mut d)?,
                        "displayName" => p.display = cbor::text(&mut d)?,
                        _ => cbor::skip(&mut d)?,
                    }
                }
            }
            _ => cbor::skip(&mut d)?,
        }
    }
    cbor::end(&d, data)?;
    Ok(p)
}

impl Authenticator {
    pub(crate) fn credential_management<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        body: &[u8],
        ev: Evidence,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        let r = parse(body)?;
        let sub = r.sub.ok_or(MISSING_PARAMETER)?;
        self.load_index(s)?;
        match sub {
            0x03 => return self.list_next(s, LIST_RPS, e),
            0x05 => return self.list_next(s, LIST_CREDS, e),
            0x01 | 0x02 | 0x04 | 0x06 | 0x07 => {}
            _ => return Err(INVALID_SUBCOMMAND),
        }
        self.listing.kind = LIST_NONE;
        let param = r.param.ok_or(PUAT_REQUIRED)?;
        if matches!(sub, 0x04 | 0x06 | 0x07) && r.params.is_empty() {
            return Err(MISSING_PARAMETER);
        }
        let protocol = check_protocol(r.protocol)?;
        self.check_token(p, protocol, &[&[sub as u8], r.params], param)?;
        if self.token.permissions & PERM_CM == 0 {
            return Err(PIN_AUTH_INVALID);
        }
        let params = parse_params(r.params)?;
        // Listing is not an act: it goes to the burst like any request
        // without one. Deleting a passkey or changing its names needs a press
        // and is recorded first (below).
        if matches!(sub, 0x01 | 0x02 | 0x04) {
            self.log_request(p, log::KIND_LISTED, None, true, 0)?;
        }
        match sub {
            0x01 => {
                self.unbound()?;
                let mut live = 0u32;
                for i in 0..CAPACITY {
                    live += u32::from(self.live_record(s, i)?.is_some());
                }
                let remaining = (CAPACITY - self.resident_count()) as u32;
                w!(e.map(2)?.u8(1)?.u32(live)?.u8(2)?.u32(remaining))?;
                Ok(())
            }
            0x02 => {
                self.unbound()?;
                let mut count = 0usize;
                for i in 0..CAPACITY {
                    let Some(record) = self.live_record(s, i)? else {
                        continue;
                    };
                    let known = self.listing.list[..count]
                        .iter()
                        .any(|&j| self.index[j as usize].rp == *record.rp_hash());
                    if !known {
                        self.listing.list[count] = i as u8;
                        count += 1;
                    }
                }
                self.begin_listing(s, LIST_RPS, count, e)
            }
            0x04 => {
                let rp_hash: [u8; 32] = params
                    .rp_hash
                    .ok_or(MISSING_PARAMETER)?
                    .try_into()
                    .map_err(|_| INVALID_PARAMETER)?;
                self.bound_to(&rp_hash)?;
                let mut count = 0usize;
                for i in 0..CAPACITY {
                    if self.index[i].rp == rp_hash && self.live_record(s, i)?.is_some() {
                        self.listing.list[count] = i as u8;
                        count += 1;
                    }
                }
                self.begin_listing(s, LIST_CREDS, count, e)
            }
            0x06 => {
                let id = params.id.ok_or(MISSING_PARAMETER)?;
                let (i, record) = self.find_record(s, id)?.ok_or(NO_CREDENTIALS)?;
                self.bound_to(record.rp_hash())?;
                if !ev.touched {
                    return Err(NEED_TOUCH);
                }
                let seq = self.log_act(p, log::OP_DELETE, ev, true, 0, record.rp_hash())?;
                if let Err(code) = s.erase(RECORD_KEY + i as u16).map_err(|_| OTHER) {
                    p.log_set_result(seq, code);
                    return Err(code);
                }
                self.index[i] = FREE;
                Ok(())
            }
            _ => {
                let id = params.id.ok_or(MISSING_PARAMETER)?;
                if !params.user {
                    return Err(MISSING_PARAMETER);
                }
                let (i, mut record) = self.find_record(s, id)?.ok_or(NO_CREDENTIALS)?;
                self.bound_to(record.rp_hash())?;
                if params.user_id != Some(record.user_id()) {
                    return Err(INVALID_PARAMETER);
                }
                if !ev.touched {
                    return Err(NEED_TOUCH);
                }
                let seq = self.log_act(p, log::OP_RENAME, ev, true, 0, record.rp_hash())?;
                record.set_user(params.name, params.display);
                let result = s
                    .write(RECORD_KEY + i as u16, &record.bytes)
                    .map_err(|_| OTHER);
                if let Err(code) = result {
                    p.log_set_result(seq, code);
                }
                result
            }
        }
    }

    /// getCredsMetadata and enumerateRPs need a token without an RP restriction.
    fn unbound(&self) -> Result<(), u8> {
        if self.token.rp.is_some() {
            Err(PIN_AUTH_INVALID)
        } else {
            Ok(())
        }
    }

    fn bound_to(&self, rp_hash: &[u8; 32]) -> Result<(), u8> {
        match self.token.rp {
            Some(bound) if bound != *rp_hash => Err(PIN_AUTH_INVALID),
            _ => Ok(()),
        }
    }

    fn begin_listing<S: Store>(
        &mut self,
        s: &mut S,
        kind: u8,
        count: usize,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        if count == 0 {
            return Err(NO_CREDENTIALS);
        }
        let record = read_record(s, self.listing.list[0] as usize)?.ok_or(OTHER)?;
        self.put_listed(&record, kind, Some(count), e)?;
        if count > 1 {
            self.listing.kind = kind;
            self.listing.count = count as u8;
            self.listing.pos = 1;
        }
        Ok(())
    }

    fn list_next<S: Store>(&mut self, s: &mut S, kind: u8, e: &mut Enc<'_>) -> Result<(), u8> {
        if self.listing.kind != kind || self.listing.pos >= self.listing.count {
            self.listing.kind = LIST_NONE;
            return Err(NOT_ALLOWED);
        }
        let i = self.listing.list[self.listing.pos as usize] as usize;
        let Some(record) = self.live_record(s, i)? else {
            self.listing.kind = LIST_NONE;
            return Err(NO_CREDENTIALS);
        };
        self.put_listed(&record, kind, None, e)?;
        self.listing.pos += 1;
        Ok(())
    }

    fn put_listed(
        &self,
        record: &Record,
        kind: u8,
        total: Option<usize>,
        e: &mut Enc<'_>,
    ) -> Result<(), u8> {
        if kind == LIST_RPS {
            w!(e.map(2 + u64::from(total.is_some()))?.u8(3)?.map(1))?;
            w!(e.str("id")?
                .str(record.rp())?
                .u8(4)?
                .bytes(record.rp_hash()))?;
            if let Some(total) = total {
                w!(e.u8(5)?.u32(total as u32))?;
            }
            return Ok(());
        }
        let key = credential_key(self.root()?, record.rp_hash(), &record.id()[2..34])?;
        let name = !record.name().is_empty();
        let display = !record.display().is_empty();
        w!(e.map(4 + u64::from(total.is_some()))?.u8(6))?;
        w!(e.map(1 + u64::from(name) + u64::from(display))?
            .str("id")?
            .bytes(record.user_id()))?;
        if name {
            w!(e.str("name")?.str(record.name()))?;
        }
        if display {
            w!(e.str("displayName")?.str(record.display()))?;
        }
        w!(e.u8(7))?;
        put_descriptor(e, record.id())?;
        w!(e.u8(8))?;
        put_cose(e, &public_of(&key), -7)?;
        if let Some(total) = total {
            w!(e.u8(9)?.u32(total as u32))?;
        }
        w!(e.u8(10)?.u8(record.protect()))?;
        Ok(())
    }

    pub(crate) fn reset<P: Platform, S: Store>(
        &mut self,
        p: &mut P,
        s: &mut S,
        body: &[u8],
        ev: Evidence,
    ) -> Result<(), u8> {
        if !body.is_empty() {
            return Err(INVALID_LENGTH);
        }
        // The power-up window is checked when the request arrives; the touch
        // that confirms it may come later.
        let in_window = p.now_ms() <= RESET_WINDOW_MS;
        if !ev.touched {
            self.reset_armed = in_window;
            return Err(if in_window { NEED_TOUCH } else { NOT_ALLOWED });
        }
        if !self.reset_armed && !in_window {
            return Err(NOT_ALLOWED);
        }
        self.reset_armed = false;
        // The record of the reset is written before anything changes, as
        // failed until the table says a reset is under way: a power cut in
        // between leaves a record that does not claim a reset that never
        // happened.
        self.logged = true;
        let act = self.act(log::OP_RESET, OTHER, ev, false, 0, &[0; 32]);
        let Some(logged) = p.log_act(&act) else {
            self.log_stopped = true;
            return Err(OTHER);
        };
        let seq = logged.seq;
        if logged.session_ended {
            self.session.close();
        }
        // Nothing earned before the reset (a signing session, a token, the
        // last press) outlives it.
        self.drop_carried_state(p);
        // Then the table says a reset is under way, so that a power loss
        // from here on is finished at the next power-up. A stick that failed
        // closed starts again from slot 0 alone: every other root goes.
        let from = if self.closed {
            Table {
                occupied: 0x01,
                active: 0,
                flags: FLAG_RESET_INCOMPLETE,
                erasing: 0xfe,
            }
        } else {
            Table {
                occupied: self.occupied,
                active: self.active,
                flags: FLAG_RESET_INCOMPLETE,
                erasing: self.erasing,
            }
        };
        if !p.save_slots(&from.encode()) {
            return Err(OTHER);
        }
        // From here a power-up finishes the reset.
        p.log_set_result(seq, OK);
        for i in 0..CAPACITY {
            self.index[i] = FREE;
        }
        self.pin = Pin::none();
        self.pin_fails = 0;
        self.uv_retries = UV_RETRIES;
        self.ready = false;
        let mut roots = Zeroizing::new([[0u8; 32]; SLOTS]);
        match boot::finish_reset(p, s, &from, &mut roots) {
            Some(table) => self.install(&table, &roots),
            None => {
                // Some step failed: nothing is made or signed until the next
                // power-up finishes the reset.
                self.close();
                p.log_set_result(seq, OTHER);
                return Err(OTHER);
            }
        }
        self.index_loaded = true;
        self.pin_loaded = true;
        self.ensure_ready(p)?;
        Ok(())
    }
}
