'use strict';
// The tunnel's TCP against a passive peer written for the test: it echoes
// everything back, drops some of our segments (retransmission) and sends its
// own out of order (the out-of-order queue), with a scaled window above 64 KiB.
const test = require('node:test');
const assert = require('assert');
const tcp = require('../src/device/tcp');

const OURS = Buffer.from('fd000000000000000000000000000002', 'hex');
const THEIRS = Buffer.from('fd000000000000000000000000000001', 'hex');

function seg(src, dst, sp, dp, seq, ack, flags, payload, options = Buffer.alloc(0), window = 8192) {
  const t = Buffer.alloc(20 + options.length + payload.length);
  t.writeUInt16BE(sp, 0); t.writeUInt16BE(dp, 2); t.writeUInt32BE(seq >>> 0, 4); t.writeUInt32BE(ack >>> 0, 8);
  t[12] = ((20 + options.length) / 4) << 4; t[13] = flags; t.writeUInt16BE(window, 14);
  options.copy(t, 20); payload.copy(t, 20 + options.length);
  const pseudo = Buffer.alloc(8); pseudo.writeUInt32BE(t.length, 0); pseudo.writeUInt32BE(6, 4);
  t.writeUInt16BE(tcp.checksum(src, dst, pseudo, t), 16);
  const ip = Buffer.alloc(8); ip.writeUInt32BE(0x60000000, 0); ip.writeUInt16BE(t.length, 4); ip[6] = 6; ip[7] = 64;
  return Buffer.concat([ip, src, dst, t]);
}

class EchoPeer {
  constructor(deliver, { drop = 0.05, reorder = 0.2, mss = 1400 } = {}) {
    this.deliver = deliver; this.drop = drop; this.reorder = reorder; this.mss = mss;
    this.iss = 1000; this.snd = this.iss + 1; this.rcv = 0; this.port = 0; this.local = 5000;
    this.held = null; this.checksumOk = true; this.seenSyn = 0; this.ooo = new Map();
  }
  out(p) {
    if (this.reorder && Math.random() < this.reorder && !this.held) {
      // held back until the next one goes, or 5 ms at most
      this.held = p;
      setTimeout(() => { if (this.held === p) { this.held = null; this.deliver(p); } }, 5);
      return;
    }
    setImmediate(() => this.deliver(p));
    if (this.held) { const h = this.held; this.held = null; setImmediate(() => this.deliver(h)); }
  }
  send(flags, payload = Buffer.alloc(0), options) {
    const p = seg(THEIRS, OURS, this.local, this.port, this.snd, this.rcv, flags, payload, options, 0xffff);
    if (payload.length) this.snd = (this.snd + payload.length) >>> 0;
    this.out(p);
  }
  take(p) {
    // checksum over the whole segment must come out as 0 (i.e. checksum() of it with the field set returns 0 or 0xffff fold)
    const t = p.subarray(40);
    const pseudo = Buffer.alloc(8); pseudo.writeUInt32BE(t.length, 0); pseudo.writeUInt32BE(6, 4);
    const cs = tcp.checksum(p.subarray(8, 24), p.subarray(24, 40), pseudo, t);
    if (cs !== 0 && cs !== 0xffff) this.checksumOk = false;
    if (this.drop && Math.random() < this.drop) return;
    const sp = t.readUInt16BE(0), seq = t.readUInt32BE(4), flags = t[13], off = (t[12] >> 4) * 4;
    const payload = t.subarray(off);
    if (flags & tcp.SYN) {
      this.seenSyn++;
      this.port = sp; this.rcv = (seq + 1) >>> 0;
      const opts = Buffer.from([2, 4, (this.mss >> 8) & 255, this.mss & 255, 1, 3, 3, 4]);   // wscale 4: window 1 MiB
      const p2 = seg(THEIRS, OURS, this.local, this.port, this.iss, this.rcv, tcp.SYN | tcp.ACK, Buffer.alloc(0), opts, 0xffff);
      setImmediate(() => this.deliver(p2));
      return;
    }
    // Like a real TCP, segments past a hole are kept until the hole is filled.
    if (payload.length) this.ooo.set(seq, Buffer.from(payload));
    // Byte by byte, as a real TCP: a kept segment that starts before what is
    // wanted but reaches past it gives its new part (segment boundaries move
    // when a retransmission is cut differently).
    let moved = true, any = false;
    while (moved) {
      moved = false;
      for (const [k, data] of this.ooo) {
        const behind = (this.rcv - k) >>> 0;
        if (behind < 0x80000000 && behind < data.length) {
          const fresh = data.subarray(behind);
          this.rcv = (this.rcv + fresh.length) >>> 0;
          for (let i = 0; i < fresh.length; i += this.mss) this.send(tcp.ACK | tcp.PSH, fresh.subarray(i, i + this.mss));
          this.ooo.delete(k);
          moved = any = true;
          break;
        }
        if (behind < 0x80000000) this.ooo.delete(k);
      }
    }
    moved = any;
    if (payload.length && !moved) this.send(tcp.ACK);   // a duplicate ACK
  }
}

for (const [name, opts, total] of [['clean link', { drop: 0, reorder: 0 }, 300000],
  ['drops and reordering', { drop: 0.05, reorder: 0.25 }, 400000],
  ['jumbo segments', { drop: 0.02, reorder: 0.1, mss: 8000 }, 2000000]]) {
  test('TCP echo: ' + name, async () => {
    let peer;
    const stack = new tcp.Stack(OURS, THEIRS, 16000, p => peer.take(p));
    peer = new EchoPeer(p => stack.deliver(p), opts);
    try {
      const conn = await stack.connect(5000, 10);
      const data = Buffer.alloc(total);
      for (let i = 0; i < total; i++) data[i] = (i * 7) % 251;
      const got = [];
      let n = 0;
      const reading = (async () => {
        while (n < total) { const b = await conn.readExact(Math.min(65536, total - n), 30); got.push(b); n += b.length; }
      })();
      for (let at = 0; at < total; at += 16384) await conn.writeAll(data.subarray(at, at + 16384));
      await reading;
      assert.ok(Buffer.concat(got).equals(data), 'echoed bytes differ');
      assert.ok(peer.checksumOk, 'a bad checksum went out');
      conn.close();
    } finally { stack.linkDown('test over'); }
  });
}

test('TCP: pieces', () => {
  assert.strictEqual(tcp.checksum(Buffer.from([0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde])), 0x1e96);
  assert.strictEqual(tcp.checksum(Buffer.from([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7])), 0x220d);
  const p1 = Buffer.concat([Buffer.from([0x60, 0, 0, 0, 0, 2, 6, 64]), Buffer.alloc(32), Buffer.from([1, 2])]);
  const r = new tcp.Reassembler();
  assert.strictEqual(r.push(Buffer.concat([p1, p1.subarray(0, 10)])).length, 1);
  assert.strictEqual(r.push(p1.subarray(10)).length, 1);
  const opts = Buffer.from([1, 2, 4, 0x1f, 0x40, 1, 3, 3, 7, 0]);
  assert.deepStrictEqual(tcp.tcpOption(opts, 2), Buffer.from([0x1f, 0x40]));
  assert.deepStrictEqual(tcp.tcpOption(opts, 3), Buffer.from([7]));
  assert.strictEqual(tcp.tcpOption(opts, 8), null);
});

test('TCP: an idle stack does not tick', async () => {
  const stack = new tcp.Stack(Buffer.alloc(16), Buffer.concat([Buffer.alloc(15), Buffer.from([1])]), 1500, () => {});
  assert.strictEqual(stack.timer, null);
  const attempt = stack.connect(5000, 0.3);
  assert.notStrictEqual(stack.timer, null);     // ticking while a connection is being made
  await assert.rejects(attempt, tcp.TcpError);
  // The attempt gave up: the ticker stops with the last connection.
  await new Promise(r => setTimeout(r, 120));
  assert.strictEqual(stack.timer, null);
  stack.linkDown('test over');
});

test('TCP: zero-window persist probe recovers when window update is lost', async () => {
  const sent = [];
  const stack = new tcp.Stack(OURS, THEIRS, 16000, p => sent.push(p));
  try {
    const connecting = stack.connect(5000, 5);
    assert.strictEqual(sent.length, 1);
    const port = sent[0].readUInt16BE(40), iss = sent[0].readUInt32BE(44);
    const ack0 = (iss + 1) >>> 0;
    const opts = Buffer.from([2, 4, 0x05, 0x78, 1, 3, 3, 0]);
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1000, ack0, tcp.SYN | tcp.ACK, Buffer.alloc(0), opts, 100));
    const conn = await connecting;
    sent.length = 0;

    // Queue 500 bytes; peer ACKs first 100 bytes with window 0.
    const payload = Buffer.alloc(500, 0x42);
    await conn.writeAll(payload, 5);
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].subarray(60).length, 100);
    sent.length = 0;

    stack.deliver(seg(THEIRS, OURS, 5000, port, 1001, (ack0 + 100) >>> 0, tcp.ACK, Buffer.alloc(0), Buffer.alloc(0), 0));
    assert.strictEqual(conn.c.peerWindow, 0);
    assert.strictEqual(conn.c.inFlight(), 0);
    assert.strictEqual(sent.length, 0);

    // Advance retransmit deadline and tick: stack sends a 1-byte zero-window probe.
    conn.c.retransmitAt = 0;
    stack.tick();
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].readUInt32BE(44), (ack0 + 100) >>> 0);
    assert.strictEqual(sent[0].subarray(60).length, 1);
    sent.length = 0;

    // Peer opens window and ACKs the 1-byte probe -> stack pumps remaining 399 bytes.
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1001, (ack0 + 101) >>> 0, tcp.ACK, Buffer.alloc(0), Buffer.alloc(0), 4096));
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].subarray(60).length, 399);
  } finally { stack.linkDown('test over'); }
});

test('TCP: zero-window reopen without accepting probe rewinds and sends full segment', async () => {
  const sent = [];
  const stack = new tcp.Stack(OURS, THEIRS, 16000, p => sent.push(p));
  try {
    const connecting = stack.connect(5000, 5);
    const port = sent[0].readUInt16BE(40), iss = sent[0].readUInt32BE(44);
    const ack0 = (iss + 1) >>> 0;
    const opts = Buffer.from([2, 4, 0x05, 0x78, 1, 3, 3, 0]);
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1000, ack0, tcp.SYN | tcp.ACK, Buffer.alloc(0), opts, 100));
    const conn = await connecting;
    sent.length = 0;

    await conn.writeAll(Buffer.alloc(300, 0x43), 5);
    sent.length = 0;
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1001, (ack0 + 100) >>> 0, tcp.ACK, Buffer.alloc(0), Buffer.alloc(0), 0));
    conn.c.retransmitAt = 0;
    stack.tick();
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].subarray(60).length, 1);
    sent.length = 0;

    // Peer dropped the 1-byte probe while window was 0, then sends a window update with ack == ack0 + 100.
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1001, (ack0 + 100) >>> 0, tcp.ACK, Buffer.alloc(0), Buffer.alloc(0), 4096));
    assert.strictEqual(sent.length, 1);
    assert.strictEqual(sent[0].readUInt32BE(44), (ack0 + 100) >>> 0);
    assert.strictEqual(sent[0].subarray(60).length, 200);
  } finally { stack.linkDown('test over'); }
});

test('TCP: stale segment does not overwrite open window with zero', async () => {
  const sent = [];
  const stack = new tcp.Stack(OURS, THEIRS, 16000, p => sent.push(p));
  try {
    const connecting = stack.connect(5000, 5);
    const port = sent[0].readUInt16BE(40), iss = sent[0].readUInt32BE(44);
    const ack0 = (iss + 1) >>> 0;
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1000, ack0, tcp.SYN | tcp.ACK, Buffer.alloc(0), Buffer.alloc(0), 4096));
    const conn = await connecting;
    // Newer segment advances seq to 1005 with open window 8192.
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1001, ack0, tcp.ACK | tcp.PSH, Buffer.from('hello'), Buffer.alloc(0), 8192));
    assert.strictEqual(conn.c.peerWindow, 8192);
    // Delayed older segment (seq 1000 < sndWl1=1001) carries stale window 0: ignored.
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1000, ack0, tcp.ACK, Buffer.alloc(0), Buffer.alloc(0), 0));
    assert.strictEqual(conn.c.peerWindow, 8192);
  } finally { stack.linkDown('test over'); }
});

test('TCP: overlapping incoming segment and out-of-order FIN are preserved', async () => {
  const sent = [];
  const stack = new tcp.Stack(OURS, THEIRS, 16000, p => sent.push(p));
  try {
    const connecting = stack.connect(5000, 5);
    const port = sent[0].readUInt16BE(40), iss = sent[0].readUInt32BE(44);
    const ack0 = (iss + 1) >>> 0;
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1000, ack0, tcp.SYN | tcp.ACK, Buffer.alloc(0), Buffer.alloc(0), 4096));
    const conn = await connecting;

    // Receive ABCD at 1001, then overlapping CDEF at 1003, then out-of-order FIN at 1009, then GH at 1007.
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1001, ack0, tcp.ACK | tcp.PSH, Buffer.from('ABCD')));
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1003, ack0, tcp.ACK | tcp.PSH, Buffer.from('CDEF')));
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1009, ack0, tcp.FIN | tcp.ACK, Buffer.alloc(0)));
    assert.strictEqual(conn.c.eof, false);
    stack.deliver(seg(THEIRS, OURS, 5000, port, 1007, ack0, tcp.ACK | tcp.PSH, Buffer.from('GH')));
    assert.strictEqual(conn.c.eof, true);
    assert.strictEqual((await conn.readExact(8, 2)).toString(), 'ABCDEFGH');
    await assert.rejects(conn.readExact(1, 2), /closed the connection/);
  } finally { stack.linkDown('test over'); }
});
