# Writing for docs.pixee.ai

## Readers

docs.pixee.ai serves customers: developers, security leads, and operators. Each page serves the reader's task: what the feature is, how to use it, and how to recover when it breaks.

## Durable pages

Write **durable** pages: a durable page survives implementation tweaks unchanged. Describe behavior as the reader meets it: what they see in the UI, the actions they take, and the outcomes they get. Leave internals to the product-os PRDs and specs; caching and regeneration rules, optimizations, validation steps, retries, internal thresholds and caps, and tuning knobs all live there.

Link to the references rather than restating them: [CLI](/api/cli), [API](/api/overview), and [Helm](/enterprise/helm) own subcommands, flags, and values. A feature page names the task and links to the reference that carries the details.

## Length budget

Match the sibling pages in the same folder; configuration guides run about 600–800 words. Past about 1,000 words, cut the page or split it.

## Source material

Treat DevRev issues, PRDs, and specs as **source material**, not a checklist. Carry a fact into the page when it changes what the reader does or expects. In the PR description, list the facts you left out on purpose, so the reviewer sees that choice.

## Reviewing docs changes

Hold reviews, including pre-PR adversarial reviews, to the same bar. Flag a wrong statement every time. Flag a missing detail when a reader would act wrongly without it; otherwise it stays out, and the page stays durable.

## Repo facts

- Links use the page's `slug`, not its file path: `[Preferences](/configuration/preferences)`. `onBrokenLinks` is `throw`, so `yarn build` catches a bad link.
- Frontmatter: `track` is `dev`, `leader`, or `both`; `content_type` is `guide`, `reference`, `conceptual`, `tutorial`, or `faq`. Copy the rest of the fields from a sibling page.
- Run `yarn format` before committing; CI runs `yarn check-format`.
