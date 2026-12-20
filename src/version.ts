// Which checker this is. A build may set __CHECKER_COMMIT__ (the commit of this repository it was built from); the
// Pactograph app records the commit it vendored and shows it beside the version.
declare const __CHECKER_COMMIT__: string | undefined;

export const CHECKER_VERSION = '1.2.2';
export const CHECKER_REPO = 'https://github.com/adoistic/pactograph-checker';
export const CHECKER_COMMIT: string | null = typeof __CHECKER_COMMIT__ === 'string' && /^[0-9a-f]{7,40}$/.test(__CHECKER_COMMIT__) ? __CHECKER_COMMIT__ : null;

/** Where to read this exact code: the commit when known, else the version's tag. */
export function checkerSourceUrl(commit: string | null = CHECKER_COMMIT): string {
  return commit ? `${CHECKER_REPO}/commit/${commit}` : `${CHECKER_REPO}/releases/tag/v${CHECKER_VERSION}`;
}
