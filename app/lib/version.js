'use strict';
// Version comparators. Each returns -1/0/1, or null when the versions can't be compared safely.

/** Dotted numeric versions (Windows builds, most installers): "10.0.20348.5761". */
function numeric(a, b) {
  const sa = String(a), sb = String(b);
  if (!/^\d+(\.\d+)*$/.test(sa) || !/^\d+(\.\d+)*$/.test(sb)) return null;
  const x = sa.split('.'), y = sb.split('.');
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = BigInt(x[i] || 0) - BigInt(y[i] || 0);
    if (d) return d < 0n ? -1 : 1;
  }
  return 0;
}

/**
 * Normalises installer versions before comparing with upstream ranges:
 * "17.8-1" -> "17.8", "3.11.4150.0" stays. Returns null if no leading numeric part.
 */
function normalizeInstallerVersion(v) {
  const m = String(v || '').trim().match(/^v?(\d+(?:\.\d+)*)/i);
  return m ? m[1] : null;
}

/** Debian/Ubuntu dpkg ordering: epoch, upstream, revision; "~" sorts before everything. */
function debian(a, b) {
  const split = (s) => {
    s = String(s);
    let epoch = 0;
    const c = s.indexOf(':');
    if (c >= 0) { epoch = Number(s.slice(0, c)) || 0; s = s.slice(c + 1); }
    const d = s.lastIndexOf('-');
    return [epoch, d < 0 ? s : s.slice(0, d), d < 0 ? '0' : s.slice(d + 1)];
  };
  const order = (c) => (c === '~' ? -1 : c === undefined ? 0 : /[A-Za-z]/.test(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256);
  const isDigit = (c) => c !== undefined && c >= '0' && c <= '9';
  const part = (x, y) => {
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      while ((i < x.length && !isDigit(x[i])) || (j < y.length && !isDigit(y[j]))) {
        const d = order(x[i]) - order(y[j]);
        if (d) return Math.sign(d);
        i++; j++;
      }
      while (x[i] === '0') i++;
      while (y[j] === '0') j++;
      const si = i, sj = j;
      while (isDigit(x[i])) i++;
      while (isDigit(y[j])) j++;
      if (i - si !== j - sj) return Math.sign((i - si) - (j - sj));
      const nx = x.slice(si, i), ny = y.slice(sj, j);
      if (nx !== ny) return nx < ny ? -1 : 1;
    }
    return 0;
  };
  const x = split(a), y = split(b);
  return Math.sign(x[0] - y[0]) || part(x[1], y[1]) || part(x[2], y[2]);
}

/** Minimal SemVer 2.0 compare (npm). Returns null for invalid input. */
const SEMVER = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
function semver(a, b) {
  const x = String(a).match(SEMVER), y = String(b).match(SEMVER);
  if (!x || !y) return null;
  for (let i = 1; i <= 3; i++) {
    const d = Number(x[i]) - Number(y[i]);
    if (d) return Math.sign(d);
  }
  if (!x[4] && !y[4]) return 0;
  if (!x[4]) return 1;
  if (!y[4]) return -1;
  const px = x[4].split('.'), py = y[4].split('.');
  for (let i = 0; i < Math.max(px.length, py.length); i++) {
    if (px[i] === undefined) return -1;
    if (py[i] === undefined) return 1;
    const nx = /^\d+$/.test(px[i]), ny = /^\d+$/.test(py[i]);
    if (nx && ny) { const d = Number(px[i]) - Number(py[i]); if (d) return Math.sign(d); }
    else if (nx) return -1;
    else if (ny) return 1;
    else if (px[i] !== py[i]) return px[i] < py[i] ? -1 : 1;
  }
  return 0;
}

module.exports = { numeric, normalizeInstallerVersion, debian, semver };
