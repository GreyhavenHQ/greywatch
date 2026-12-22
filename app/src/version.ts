/**
 * The Greywatch version (../scripts/version.sh): X.Y.Z for a release, with
 * "+main.<run>.g<sha>" or "+dev.g<sha>" for other builds. Set at build time
 * by the justfile and the release builds (VITE_GREYWATCH_VERSION); "dev" if
 * the UI was built without it.
 */
export const appVersion: string = import.meta.env.VITE_GREYWATCH_VERSION || "dev";
