'use strict';
// A small userspace TCP over IPv6, enough for outbound connections through
// the CDTunnel (a byte stream of raw IPv6 packets inside TLS). Node runs one
// thread, so where the a-Shell build takes a lock and waits on a condition,
// this one awaits a promise that the packet handler or the ticker resolves.
//
// Scope: active open, in-order delivery with an out-of-order queue, our window
// fixed at 64 KiB (window scale option with shift 0), the peer's window scaled
// as its SYN-ACK says (RFC 7323), at most 1 MiB in flight, MSS from the tunnel
// MTU (at most 8192 - 60) and the SYN-ACK, timer-based retransmission of the
// oldest unacknowledged segment with exponential back-off, and fast
// retransmit on the third duplicate ACK.

const crypto = require('crypto');
const { TimeoutError } = require('../util');
const { line: log } = require('../log');

const FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10;
const OUR_WINDOW = 65535;
const SEND_BUFFER = 1 << 20;
const SEND_WINDOW = 1 << 20;
const DEFAULT_MSS = 1220;
const TICK = 50;
const STALL_TIMEOUT = 45;

class TcpError extends Error {}

const lt = (a, b) => ((a - b) >>> 0) >= 0x80000000;
const le = (a, b) => a === b || lt(a, b);
const now = () => Date.now() / 1000;

/** RFC 1071 over the given buffers, as one (an odd total padded with a zero).
 *  The sum of 16-bit words with end-around carry is the number they make,
 *  modulo 0xFFFF (2^16 ≡ 1, so 32-bit words may be summed whole), a positive
 *  multiple counting as 0xFFFF. */
function checksum(...parts) {
  let sum = 0, carry = null, any = false;
  for (const data of parts) {
    let i = 0;
    const n = data.length;
    if (carry !== null && n) { sum += (carry << 8) | data[0]; carry = null; i = 1; }
    for (; i + 4 <= n; i += 4) sum += data.readUInt32BE(i);
    for (; i + 2 <= n; i += 2) sum += (data[i] << 8) | data[i + 1];
    if (i < n) carry = data[i];
    if (sum) any = true;
    if (sum > 0x10000000000000) sum %= 0xffff;
  }
  if (carry !== null) { sum += carry << 8; if (carry) any = true; }
  let s = sum % 0xffff;
  if (s === 0 && any) s = 0xffff;
  return ~s & 0xffff;
}

function tcpOption(options, kind) {
  let at = 0;
  while (at < options.length) {
    const k = options[at];
    if (k === 0) return null;
    if (k === 1) { at++; continue; }
    if (at + 1 >= options.length) return null;
    const n = options[at + 1];
    if (n < 2 || at + n > options.length) return null;
    if (k === kind) return options.subarray(at + 2, at + n);
    at += n;
  }
  return null;
}

/** Bytes written but not yet acknowledged. */
class SendBuf {
  constructor() { this.chunks = []; this.start = 0; this.len = 0; }
  get length() { return this.len; }
  push(data) { if (data.length) { this.chunks.push(data); this.len += data.length; } }
  range(a, b) {
    const out = Buffer.alloc(b - a);
    let skip = this.start + a, written = 0;
    for (const ch of this.chunks) {
      if (skip >= ch.length) { skip -= ch.length; continue; }
      const n = ch.copy(out, written, skip, Math.min(ch.length, skip + (b - a - written)));
      written += n; skip = 0;
      if (written >= b - a) break;
    }
    return out;
  }
  consume(n) {
    n = Math.min(n, this.len);
    this.len -= n;
    let at = this.start + n;
    while (this.chunks.length && at >= this.chunks[0].length) { at -= this.chunks[0].length; this.chunks.shift(); }
    this.start = this.chunks.length ? at : 0;
  }
}

class Waiters {
  constructor() { this.list = []; }
  wait(ms) {
    return new Promise(resolve => {
      const f = () => { clearTimeout(t); resolve(); };
      const t = setTimeout(() => { this.list = this.list.filter(x => x !== f); resolve(); }, ms);
      this.list.push(f);
    });
  }
  notifyAll() { const l = this.list; this.list = []; for (const f of l) f(); }
}

class Conn {
  constructor(localPort, remotePort, iss) {
    this.localPort = localPort; this.remotePort = remotePort;
    this.established = false; this.iss = iss;
    this.sndUna = iss; this.sndNxt = (iss + 1) >>> 0; this.rcvNxt = 0;
    this.sndWl1 = 0; this.sndWl2 = iss;
    this.peerWindow = 65535; this.peerShift = 0; this.mss = DEFAULT_MSS;
    this.out = new SendBuf();
    this.ooo = new Map();
    const t = now();
    this.rto = 0.4; this.retransmitAt = t + 1; this.synDeadline = t + 10;
    this.lastAckAt = t;
    this.finSent = false; this.finReceived = false;
    this.finSeq = null;
    this.closing = null;
    this.incoming = []; this.incomingLen = 0;
    this.eof = false;
    this.error = null;
    this.changed = new Waiters();
    this.dupAcks = 0;
    this.recover = null;
  }
  inFlight() { return Math.min((this.sndNxt - this.sndUna) >>> 0, this.out.length); }
}

/** One TCP connection through the tunnel. */
class TcpConn {
  constructor(stack, conn) { this.stack = stack; this.c = conn; }

  /** Queues `data`; waits while 1 MiB or more is not yet acknowledged. */
  async writeAll(data, timeout = 120) {
    const s = this.stack, c = this.c;
    if (c.error) throw new TcpError(c.error);
    if (!c.established || c.closing !== null) throw new TcpError('connection closed');
    const wasIdle = !c.out.length;
    c.out.push(Buffer.from(data));
    if (wasIdle) {
      const t = now();
      c.lastAckAt = t;
      if (c.peerWindow === 0) c.retransmitAt = t + c.rto;
    }
    s.pump(c);
    const end = now() + timeout;
    while (c.out.length >= SEND_BUFFER && !c.error) {
      const left = end - now();
      if (left <= 0) throw new TcpError('the device stopped taking data');
      await c.changed.wait(Math.min(left, 1) * 1000);
    }
    if (c.error) throw new TcpError(c.error);
  }

  async more(have, timeout) {
    const c = this.c, end = now() + timeout;
    while (c.incomingLen <= have) {
      if (c.error) throw new TcpError(c.error);
      if (c.eof) throw new TcpError('the device closed the connection');
      const left = end - now();
      if (left <= 0) {
        log(`tcp: port ${c.remotePort} timed out (in_flight=${c.inFlight()} queued=${c.out.length} peer_win=${c.peerWindow} incoming=${c.incomingLen})`);
        throw new TimeoutError('the device did not answer in time');
      }
      await c.changed.wait(Math.min(left, 1) * 1000);
    }
  }

  async readExact(n, timeout = 60) {
    const c = this.c;
    while (c.incomingLen < n) await this.more(c.incomingLen, timeout);
    // Takes only the chunks it needs: a 4-byte header must not copy a whole megabyte behind it.
    const parts = [];
    let need = n;
    while (need > 0) {
      const head = c.incoming[0];
      if (head.length <= need) { parts.push(head); c.incoming.shift(); need -= head.length; }
      else { parts.push(head.subarray(0, need)); c.incoming[0] = head.subarray(need); need = 0; }
    }
    c.incomingLen -= n;
    return parts.length === 1 ? Buffer.from(parts[0]) : Buffer.concat(parts, n);
  }

  /** What has come in (waits for at least one byte); empty once the device closed it. */
  async readSome(max = 65536, timeout = 60) {
    const c = this.c;
    if (!c.incomingLen) {
      try { await this.more(0, timeout); } catch (e) {
        if (e instanceof TcpError && c.eof && !c.incomingLen) return Buffer.alloc(0);
        throw e;
      }
    }
    return this.readExact(Math.min(max, c.incomingLen), timeout);
  }

  close() { this.stack.close(this.c); }
  abort() { this.stack.abort(this.c); }
}

/** The stack bound to one tunnel. `send` puts a raw IPv6 packet on the link;
 *  `deliver` takes one from it. `mtu` is the tunnel's. */
class Stack {
  constructor(local, remote, mtu, send) {
    this.local = local; this.remote = remote;
    this.maxMss = Math.min(Math.max(mtu, 1280), 8192) - 60;
    this.send = send;
    this.conns = new Map();
    this.down = null;
    this.stopped = false;
    this.timer = null;
  }

  /** The ticker runs while a connection is open, and stops with the last:
   *  an idle tunnel wakes nothing 20 times a second. */
  ticking() {
    if (this.timer || this.stopped) return;
    this.timer = setInterval(() => this.tick(), TICK);
    if (this.timer.unref) this.timer.unref();
  }

  segment(c, flags, seq, payload = Buffer.alloc(0), options = Buffer.alloc(0)) {
    const headerLen = 20 + options.length;
    const tcp = Buffer.alloc(headerLen + payload.length);
    tcp.writeUInt16BE(c.localPort, 0); tcp.writeUInt16BE(c.remotePort, 2);
    tcp.writeUInt32BE(seq >>> 0, 4); tcp.writeUInt32BE(flags & ACK ? c.rcvNxt : 0, 8);
    tcp[12] = (headerLen / 4) << 4; tcp[13] = flags; tcp.writeUInt16BE(OUR_WINDOW, 14);
    options.copy(tcp, 20); payload.copy(tcp, headerLen);
    const pseudo = Buffer.alloc(8); pseudo.writeUInt32BE(tcp.length, 0); pseudo.writeUInt32BE(6, 4);
    tcp.writeUInt16BE(checksum(this.local, this.remote, pseudo, tcp), 16);
    const ip = Buffer.alloc(8);
    ip.writeUInt32BE(0x60000000, 0); ip.writeUInt16BE(tcp.length, 4); ip[6] = 6; ip[7] = 64;
    this.send(Buffer.concat([ip, this.local, this.remote, tcp]));
  }

  synOptions() {
    const b = Buffer.alloc(8);
    b[0] = 2; b[1] = 4; b.writeUInt16BE(this.maxMss, 2); b[4] = 1; b[5] = 3; b[6] = 3; b[7] = 0;
    return b;
  }

  sendAck(c) { if (c.established) this.segment(c, ACK, c.sndNxt); }

  pump(c) {
    if (!c.established) return;
    let sent = c.inFlight(), seq = c.sndNxt, moved = false;
    const wasEmpty = sent === 0;
    const window = Math.min(c.peerWindow, SEND_WINDOW);
    while (sent < c.out.length) {
      const room = window - sent;
      if (room <= 0) break;
      const n = Math.min(c.out.length - sent, c.mss, room);
      this.segment(c, ACK | PSH, seq, c.out.range(sent, sent + n));
      seq = (seq + n) >>> 0;
      sent += n;
      moved = true;
    }
    if (moved) {
      c.sndNxt = seq;
      if (wasEmpty) c.retransmitAt = now() + c.rto;
    }
  }

  fail(c, why) {
    if (this.conns.get(c.localPort) === c) this.conns.delete(c.localPort);
    c.error = why;
    c.changed.notifyAll();
  }

  async connect(port, timeout = 15) {
    if (this.down) throw new TcpError(this.down);
    let local;
    do { local = 40000 + crypto.randomInt(20000); } while (this.conns.has(local));
    const c = new Conn(local, port, crypto.randomBytes(4).readUInt32BE(0));
    this.conns.set(local, c);
    this.ticking();
    this.segment(c, SYN, c.iss, Buffer.alloc(0), this.synOptions());
    const end = now() + timeout;
    while (!c.established) {
      if (c.error) throw new TcpError(c.error);
      const left = end - now();
      if (left <= 0) { this.conns.delete(local); throw new TcpError('TCP connection to port ' + port + ' timed out'); }
      await c.changed.wait(Math.min(left, 1) * 1000);
    }
    return new TcpConn(this, c);
  }

  deliver(p) {
    if (p.length < 40 || p[0] >> 4 !== 6 || !p.subarray(24, 40).equals(this.local)) return;
    let nxt = p[6], at = 40;
    while ([0, 43, 44, 60].includes(nxt)) {
      if (p.length < at + 8) return;
      const current = nxt;
      nxt = p[at];
      at += current === 44 ? 8 : (p[at + 1] + 1) * 8;
    }
    if (nxt !== 6 || p.length < at + 20) return;
    const t = p.subarray(at);
    const src = t.readUInt16BE(0), dst = t.readUInt16BE(2), seq = t.readUInt32BE(4), ack = t.readUInt32BE(8);
    const off = (t[12] >> 4) * 4, flags = t[13], window = t.readUInt16BE(14);
    if (off < 20 || t.length < off) return;
    const payload = t.subarray(off);
    const c = this.conns.get(dst);
    if (!c || c.remotePort !== src) return;
    if (flags & RST) { this.fail(c, 'the device reset the connection'); return; }
    if (!c.established) {
      if (flags & SYN && flags & ACK && ack === ((c.iss + 1) >>> 0)) {
        const mss = tcpOption(t.subarray(20, off), 2);
        if (mss && mss.length === 2) c.mss = Math.min(Math.max(mss.readUInt16BE(0), 536), this.maxMss);
        const shift = tcpOption(t.subarray(20, off), 3);
        c.peerShift = shift && shift.length ? Math.min(shift[0], 14) : 0;
        c.sndUna = ack; c.rcvNxt = (seq + 1) >>> 0; c.peerWindow = window;
        c.sndWl1 = seq; c.sndWl2 = ack; c.lastAckAt = now();
        c.established = true;
        this.sendAck(c);
        c.changed.notifyAll();
      }
      return;
    }
    if (flags & ACK && le(c.sndUna, ack) && le(ack, c.sndNxt)) {
      const acked = (ack - c.sndUna) >>> 0;
      const prevWindow = c.peerWindow;
      if (lt(c.sndWl1, seq) || (c.sndWl1 === seq && le(c.sndWl2, ack))) {
        c.peerWindow = window * 2 ** c.peerShift;
        c.sndWl1 = seq; c.sndWl2 = ack;
      }
      // Fast retransmit (RFC 5681): the third duplicate ACK resends the
      // oldest segment at once instead of waiting for the timer. Window
      // updates and zero-window ACKs do not count as duplicate ACKs.
      // NewReno (RFC 6582): until everything sent before it is acknowledged,
      // each partial ACK resends the next hole too.
      let resend = false;
      if (!acked && !payload.length && !(flags & (SYN | FIN)) && c.inFlight() &&
          c.peerWindow > 0 && c.peerWindow === prevWindow) {
        if (++c.dupAcks === 3 && c.recover === null) { resend = true; c.recover = c.sndNxt; }
      } else if (acked) {
        c.dupAcks = 0;
        if (c.recover !== null) {
          if (lt(ack, c.recover)) resend = true; else c.recover = null;
        }
      }
      c.out.consume(acked);
      c.sndUna = ack;
      const tNow = now();
      if (resend && c.inFlight()) {
        this.segment(c, ACK | PSH, c.sndUna, c.out.range(0, Math.min(c.inFlight(), c.mss)));
        c.retransmitAt = tNow + c.rto;
      }
      if (acked) {
        c.rto = 0.4;
        c.lastAckAt = tNow;
        if (!resend) c.retransmitAt = tNow + c.rto;
      } else if (prevWindow > 0 && c.peerWindow === 0 && !c.inFlight() && c.out.length) {
        c.retransmitAt = tNow + c.rto;
      } else if (prevWindow === 0 && c.peerWindow > 0) {
        c.rto = 0.4;
        c.lastAckAt = tNow;
        if (c.inFlight() === 1) {
          // Peer reopened its window without accepting our 1-byte probe:
          // rewind so pump() sends a full segment starting at sndUna.
          c.sndNxt = c.sndUna;
        }
      }
      if (c.out.length < SEND_BUFFER) c.changed.notifyAll();
      if (c.closing !== null && !c.out.length) { this.close(c); return; }
    }
    // A segment below what is awaited is a keepalive probe (iOS sends one after some idle seconds, and resets the
    // connection when nothing comes back), or a repeat whose acknowledgment was lost: both are answered.
    const finEnd = (seq + payload.length) >>> 0;
    let needAck = payload.length > 0 || lt(seq, c.rcvNxt);
    let dataSeq = seq, dataPayload = payload;
    if (dataPayload.length) {
      if (lt(dataSeq, c.rcvNxt)) {
        const overlap = (c.rcvNxt - dataSeq) >>> 0;
        dataPayload = overlap < dataPayload.length ? dataPayload.subarray(overlap) : Buffer.alloc(0);
        dataSeq = c.rcvNxt;
      }
      if (dataPayload.length) {
        if (dataSeq === c.rcvNxt) {
          c.rcvNxt = (c.rcvNxt + dataPayload.length) >>> 0;
          c.incoming.push(Buffer.from(dataPayload)); c.incomingLen += dataPayload.length;
          while (c.ooo.size) {
            const ready = [];
            for (const k of c.ooo.keys()) if (le(k, c.rcvNxt)) ready.push(k);
            if (!ready.length) break;
            for (const s of ready) {
              const data = c.ooo.get(s); c.ooo.delete(s);
              const overlap = (c.rcvNxt - s) >>> 0;
              if (overlap < data.length) {
                const fresh = overlap ? data.subarray(overlap) : data;
                c.rcvNxt = (c.rcvNxt + fresh.length) >>> 0;
                c.incoming.push(fresh); c.incomingLen += fresh.length;
              }
            }
          }
          c.changed.notifyAll();
        } else if (lt(c.rcvNxt, dataSeq)) {
          const old = c.ooo.get(dataSeq);
          if (!old || dataPayload.length > old.length) c.ooo.set(dataSeq, Buffer.from(dataPayload));
        }
      }
    }
    if (flags & FIN && !c.finReceived) {
      if (finEnd === c.rcvNxt || lt(c.rcvNxt, finEnd)) c.finSeq = finEnd;
    }
    if (c.finSeq !== null && c.finSeq === c.rcvNxt && !c.finReceived) {
      c.rcvNxt = (c.rcvNxt + 1) >>> 0;
      c.finReceived = c.eof = true;
      c.finSeq = null;
      c.changed.notifyAll();
      needAck = true;
    }
    if (needAck) this.sendAck(c);
    this.pump(c);
  }

  tick() {
    if (this.stopped || !this.conns.size) { clearInterval(this.timer); this.timer = null; return; }
    const t = now();
    for (const c of Array.from(this.conns.values())) {
      if (c.closing !== null) {
        this.close(c);
        if (this.conns.get(c.localPort) !== c) continue;
      }
      if (!c.established) {
        if (t > c.synDeadline) this.fail(c, 'the device did not answer the TCP connection (service port closed?)');
        else if (t >= c.retransmitAt) {
          this.segment(c, SYN, c.iss, Buffer.alloc(0), this.synOptions());
          c.retransmitAt = t + 1;
        }
        continue;
      }
      const inFlight = c.inFlight();
      if (c.out.length && t - c.lastAckAt > STALL_TIMEOUT) {
        log(`tcp: port ${c.remotePort} stalled for ${Math.round(t - c.lastAckAt)} s (in_flight=${inFlight} queued=${c.out.length} peer_win=${c.peerWindow})`);
        this.fail(c, 'the device stopped taking data');
        continue;
      }
      if (inFlight && t >= c.retransmitAt) {
        this.segment(c, ACK | PSH, c.sndUna, c.out.range(0, Math.min(inFlight, c.mss)));
        c.dupAcks = 0; c.recover = null;
        c.rto = Math.min(c.rto * 2, 4.0);
        c.retransmitAt = t + c.rto;
      } else if (!inFlight && c.out.length && c.peerWindow === 0) {
        // Zero-window persist probe (RFC 9293 3.8.6.1): send 1 byte so a lost
        // window update cannot deadlock the connection.
        if (t >= c.retransmitAt) {
          this.segment(c, ACK | PSH, c.sndUna, c.out.range(0, 1));
          c.sndNxt = (c.sndUna + 1) >>> 0;
          c.rto = Math.min(c.rto * 2, 4.0);
          c.retransmitAt = t + c.rto;
        }
      } else if (inFlight < c.out.length) this.pump(c);
    }
  }

  /** Drops the connection at once without lingering for queued bytes to drain. */
  abort(c) {
    if (this.conns.get(c.localPort) !== c) return;
    if (c.established && !c.finSent) { c.finSent = true; this.segment(c, RST | ACK, c.sndNxt); }
    this.conns.delete(c.localPort);
    c.error = c.error || 'connection closed';
    c.changed.notifyAll();
  }

  /** FIN once everything written has been acknowledged (or after 15 s). */
  close(c) {
    if (this.conns.get(c.localPort) !== c) return;
    if (!c.established) { this.conns.delete(c.localPort); return; }
    if (c.closing === null) c.closing = now();
    if (!c.out.length || now() - c.closing > 15) {
      if (!c.finSent) { c.finSent = true; this.segment(c, FIN | ACK, c.sndNxt); }
      this.conns.delete(c.localPort);
      c.error = c.error || 'connection closed';
      c.changed.notifyAll();
    }
  }

  linkDown(why) {
    for (const c of Array.from(this.conns.values())) this.fail(c, why);
    this.down = this.down || why;
    this.stopped = true;
    clearInterval(this.timer);
    this.timer = null;
  }
}

/** Splits a byte stream into IPv6 packets. */
class Reassembler {
  constructor() { this.buf = Buffer.alloc(0); }
  push(data) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, data]) : Buffer.from(data);
    const out = [];
    let at = 0;
    while (this.buf.length - at >= 40) {
      const total = 40 + this.buf.readUInt16BE(at + 4);
      if (this.buf.length - at < total) break;
      out.push(this.buf.subarray(at, at + total));
      at += total;
    }
    this.buf = this.buf.subarray(at);
    return out;
  }
}

module.exports = { Stack, TcpConn, TcpError, Reassembler, checksum, tcpOption, FIN, SYN, RST, PSH, ACK };
