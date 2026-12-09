// Single geometry source for the OID4Pay mark: bounds.
//
// Four corner brackets frame one dot. The dot is the payment an agent makes;
// the brackets are the bounds a human signed. The same motif frames the
// mandate, the merchant's check and the agent run on the site, so the logo is
// the system in miniature. Colourways: white brackets and a sun-yellow dot on
// cobalt; ink brackets and a cobalt dot on cream.
//
// Everything that draws the logo (the site header, the app, the favicon, the
// Open Graph image) renders from these numbers, so the mark cannot drift.

export const GRID = { w: 24, h: 24 };
const VIEW = `0 0 ${GRID.w} ${GRID.h}`;

const IN = 2; // inset of the frame from the canvas edge
const ARM = 6.5; // bracket arm length, measured from the frame corner
const R = 2.25; // bracket corner radius
const FAR = GRID.w - IN;

/** The four brackets as one path (open subpaths, stroked). */
export const BRACKETS_PATH = [
  `M${IN} ${IN + ARM}V${IN + R}A${R} ${R} 0 0 1 ${IN + R} ${IN}H${IN + ARM}`,
  `M${FAR - ARM} ${IN}H${FAR - R}A${R} ${R} 0 0 1 ${FAR} ${IN + R}V${IN + ARM}`,
  `M${FAR} ${FAR - ARM}V${FAR - R}A${R} ${R} 0 0 1 ${FAR - R} ${FAR}H${FAR - ARM}`,
  `M${IN + ARM} ${FAR}H${IN + R}A${R} ${R} 0 0 1 ${IN} ${FAR - R}V${FAR - ARM}`,
].join('');

/** The payment: one dot, centred. */
export const DOT = { cx: GRID.w / 2, cy: GRID.h / 2, r: 3.25 };

export const COLORS = {
  cobalt: '#2338E0',
  sun: '#FFD84D',
  ink: '#0E1647',
  cream: '#FBF8F1',
  white: '#FFFFFF',
};

const svg = (viewBox, body, extra = '') =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}" fill="none"${extra}>${body}</svg>`;

/**
 * Full mark: brackets in `frame`, the dot in `dot`. Pass 'currentColor' to
 * follow the text colour.
 */
export function markSvg({ frame = 'currentColor', dot = COLORS.cobalt, title, weight = 2 } = {}) {
  const t = title ? `<title>${title}</title>` : '';
  return svg(
    VIEW,
    `${t}<path d="${BRACKETS_PATH}" stroke="${frame}" stroke-width="${weight}" stroke-linecap="round" stroke-linejoin="round"/>` +
      `<circle cx="${DOT.cx}" cy="${DOT.cy}" r="${DOT.r}" fill="${dot}"/>`,
  );
}

/** Small mark for 16 to 24 px: heavier brackets and a larger dot. */
export function markSmallSvg({ frame = COLORS.white, dot = COLORS.sun } = {}) {
  return svg(
    VIEW,
    `<path d="${BRACKETS_PATH}" stroke="${frame}" stroke-width="2.75" stroke-linecap="round" stroke-linejoin="round"/>` +
      `<circle cx="${DOT.cx}" cy="${DOT.cy}" r="${DOT.r + 0.5}" fill="${dot}"/>`,
  );
}

/** Favicon: the small mark on a cobalt rounded square so it reads on any tab. */
export function faviconSvg() {
  return svg(
    '0 0 32 32',
    `<rect width="32" height="32" rx="8" fill="${COLORS.cobalt}"/>` +
      `<g transform="translate(4 4)">` +
      `<path d="${BRACKETS_PATH}" stroke="${COLORS.white}" stroke-width="2.75" stroke-linecap="round" stroke-linejoin="round"/>` +
      `<circle cx="${DOT.cx}" cy="${DOT.cy}" r="${DOT.r + 0.5}" fill="${COLORS.sun}"/>` +
      `</g>`,
  );
}
