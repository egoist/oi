import manifest from "../../package.grace?raw"

const version = manifest.match(/^\s*version:\s*"([^"]+)"/m)?.[1]
if (!version) throw new Error("Missing version in package.grace")

export const site = {
  name: "oi",
  title: "oi — any model, one tiny binary",
  description: "A terminal coding agent. Every risky call reviewed, every edit rewindable.",
  url: "https://oi.egoist.dev",
  // Social preview, 1200×630. Source: og/og.html; regenerate with `bun run og`.
  image: "https://oi.egoist.dev/og.png",
  repo: "https://github.com/egoist/oi",
  version: `v${version}`,
}
