// A visual fingerprint for a signature: a row of bars whose heights come from a
// hash of the signed content. The same input always draws the same bars, so a
// mandate's fingerprint is recognisable and a changed mandate visibly differs.
// Decorative: the real signature is over the credential, not this hash.
//
// One source for the site components and the Open Graph images.

/** 32-bit FNV-1a over the UTF-16 code units of `input`. */
export function fnv1a(input) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/**
 * `count` bar heights in [min, 1], deterministic for `seed`. A xorshift stream
 * seeded by the FNV-1a hash spreads the values evenly.
 */
export function fingerprint(seed, count = 32, min = 0.28) {
  let state = fnv1a(seed) || 0x9e3779b9;
  const bars = [];
  for (let i = 0; i < count; i += 1) {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    const unit = (state % 1000) / 999;
    bars.push(Math.round((min + unit * (1 - min)) * 1000) / 1000);
  }
  return bars;
}
