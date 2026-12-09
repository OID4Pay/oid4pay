export declare const GRID: { w: number; h: number };
export declare const BRACKETS_PATH: string;
export declare const DOT: { cx: number; cy: number; r: number };
export declare const COLORS: { cobalt: string; sun: string; ink: string; cream: string; white: string };
export declare function markSvg(options?: { frame?: string; dot?: string; title?: string; weight?: number }): string;
export declare function markSmallSvg(options?: { frame?: string; dot?: string }): string;
export declare function faviconSvg(): string;
