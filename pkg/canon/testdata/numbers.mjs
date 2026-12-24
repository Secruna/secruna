// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0
//
// Writes numbers.tsv: big-endian IEEE 754 bits in hexadecimal, a tab, and the value as
// ECMAScript Number.prototype.toString renders it, the rendering that RFC 8785 requires.
// The input values are fixed, so that every run writes the same file:
//
//     node pkg/canon/testdata/numbers.mjs > pkg/canon/testdata/numbers.tsv

const view = new DataView(new ArrayBuffer(8));
const MASK = (1n << 64n) - 1n;

function fromBits(bits) {
  view.setBigUint64(0, bits);
  return view.getFloat64(0);
}

function toBits(value) {
  view.setFloat64(0, value);
  return view.getBigUint64(0);
}

const all = new Set();
function add(bits) {
  if (Number.isFinite(fromBits(bits))) all.add(bits);
}

// Each power of ten; the doubles next to it where the notation changes or digits run out.
for (let e = -323; e <= 308; e++) {
  const bits = toBits(Number(`1e${e}`));
  add(bits);
  if (e >= -8 && e <= 24) {
    add(bits - 1n);
    add(bits + 1n);
    add(bits | (1n << 63n));
  }
}

// The limits of the subnormal, normal and exact integer ranges.
for (const v of [0, -0, Number.MIN_VALUE, Number.MAX_VALUE, 2 ** -1022, 2 ** 53 - 1, 2 ** 53, 2 ** 53 + 2]) {
  add(toBits(v));
}
add(toBits(2 ** -1022) - 1n);

// Bit patterns from SplitMix64 with a fixed seed.
let state = 8785n;
for (let i = 0; i < 1000; i++) {
  state = (state + 0x9e3779b97f4a7c15n) & MASK;
  let z = state;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK;
  z ^= z >> 31n;
  add(z);
  // The same digits with an exponent between 2^-32 and 2^95, where both notations occur.
  add((z & ~(0x7ffn << 52n)) | ((991n + ((z >> 52n) & 127n)) << 52n));
}

let out = "";
for (const bits of all) {
  out += `${bits.toString(16).padStart(16, "0")}\t${String(fromBits(bits))}\n`;
}
process.stdout.write(out);
