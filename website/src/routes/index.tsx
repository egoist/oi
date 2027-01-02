import { createFileRoute } from "@tanstack/solid-router"
import { Install } from "~/components/install"
import { Mark } from "~/components/mark"
import { site } from "~/site"

export const Route = createFileRoute("/")({ component: Home })

function Home() {
  return (
    <main class="home">
      <Mark class="monolith" title="oi" />
      <section class="pitch">
        <h1>
          Any model,
          <br />
          one tiny binary.
        </h1>
        <p class="lede">
          A terminal coding agent. Every risky call reviewed, every edit rewindable.
        </p>
        <Install />
        <p class="meta">
          <span>{site.version}</span>
          <span>Linux / macOS / Windows</span>
          <span>≈ 4 MiB</span>
        </p>
      </section>
    </main>
  )
}
